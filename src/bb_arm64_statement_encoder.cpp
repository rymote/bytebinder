/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_arm64_statement_encoder.h"
#include "bb_memory_operation_exception.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstring>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace bytebinder {
    namespace {
        using asmjit::BaseInst;
        using asmjit::Imm;
        using asmjit::Operand;
        using asmjit::arm::CondCode;
        using asmjit::arm::Mem;
        using asmjit::arm::OffsetMode;
        using asmjit::arm::Shift;
        using asmjit::arm::ShiftOp;
        namespace a64 = asmjit::a64;

        constexpr size_t maximum_operands = 6;

        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception(reason, memory_error_code::ASSEMBLY_FAILED);
        }

        std::string trimmed_lowercase(std::string_view text) {
            const auto first = text.find_first_not_of(" \t\r");
            if (first == std::string_view::npos) return {};
            const auto last = text.find_last_not_of(" \t\r");
            std::string result(text.substr(first, last - first + 1));
            std::transform(result.begin(), result.end(), result.begin(), [](unsigned char character) {
                return static_cast<char>(std::tolower(character));
            });
            return result;
        }

        std::vector<std::string> split_operands(std::string_view text) {
            std::vector<std::string> pieces;
            int depth = 0;
            size_t start = 0;
            for (size_t cursor = 0; cursor <= text.size(); ++cursor) {
                const char character = cursor < text.size() ? text[cursor] : ',';
                if (character == '[' || character == '{') ++depth;
                if (character == ']' || character == '}') --depth;
                if (character != ',' || (depth > 0 && cursor < text.size())) continue;
                pieces.push_back(trimmed_lowercase(text.substr(start, cursor - start)));
                start = cursor + 1;
            }
            if (pieces.size() == 1 && pieces.front().empty()) pieces.clear();
            return pieces;
        }

        std::optional<CondCode> parse_condition(std::string_view text) {
            static constexpr std::array<std::pair<std::string_view, CondCode>, 18> conditions = {{
                {"eq", CondCode::kEQ}, {"ne", CondCode::kNE}, {"cs", CondCode::kCS}, {"hs", CondCode::kHS},
                {"cc", CondCode::kCC}, {"lo", CondCode::kLO}, {"mi", CondCode::kMI}, {"pl", CondCode::kPL},
                {"vs", CondCode::kVS}, {"vc", CondCode::kVC}, {"hi", CondCode::kHI}, {"ls", CondCode::kLS},
                {"ge", CondCode::kGE}, {"lt", CondCode::kLT}, {"gt", CondCode::kGT}, {"le", CondCode::kLE},
                {"al", CondCode::kAL}, {"nv", CondCode::kNA},
            }};
            for (const auto& [name, condition] : conditions) {
                if (name == text) return condition;
            }
            return std::nullopt;
        }

        std::optional<ShiftOp> parse_shift_name(std::string_view text) {
            static constexpr std::array<std::pair<std::string_view, ShiftOp>, 13> shifts = {{
                {"lsl", ShiftOp::kLSL}, {"lsr", ShiftOp::kLSR}, {"asr", ShiftOp::kASR}, {"ror", ShiftOp::kROR},
                {"msl", ShiftOp::kMSL}, {"uxtb", ShiftOp::kUXTB}, {"uxth", ShiftOp::kUXTH}, {"uxtw", ShiftOp::kUXTW},
                {"uxtx", ShiftOp::kUXTX}, {"sxtb", ShiftOp::kSXTB}, {"sxth", ShiftOp::kSXTH}, {"sxtw", ShiftOp::kSXTW},
                {"sxtx", ShiftOp::kSXTX},
            }};
            for (const auto& [name, operation] : shifts) {
                if (name == text) return operation;
            }
            return std::nullopt;
        }

        std::optional<int64_t> parse_integer(std::string_view text) {
            if (!text.empty() && text.front() == '#') text.remove_prefix(1);
            const bool is_negative = !text.empty() && text.front() == '-';
            if (is_negative) text.remove_prefix(1);
            int base = 10;
            if (text.size() > 2 && text[0] == '0' && text[1] == 'x') {
                base = 16;
                text.remove_prefix(2);
            }
            uint64_t value = 0;
            const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, base);
            if (text.empty() || parsed.ec != std::errc() || parsed.ptr != text.data() + text.size()) return std::nullopt;
            return static_cast<int64_t>(is_negative ? 0 - value : value);
        }

        std::optional<double> parse_decimal(const std::string& text) {
            const std::string digits = !text.empty() && text.front() == '#' ? text.substr(1) : text;
            if (digits.find('.') == std::string::npos || digits.find_first_not_of("0123456789.e+-") != std::string::npos) return std::nullopt;
            try {
                size_t used = 0;
                const double value = std::stod(digits, &used);
                return used == digits.size() ? std::optional(value) : std::nullopt;
            } catch (const std::exception&) {
                return std::nullopt;
            }
        }

        std::optional<Operand> parse_vector_register(const std::string& text, uint32_t number, std::string_view arrangement) {
            const a64::Vec vector = a64::VecV(number);
            std::string_view shape = arrangement;
            std::optional<int64_t> index;
            if (const auto bracket = shape.find('['); bracket != std::string_view::npos && shape.back() == ']') {
                index = parse_integer(shape.substr(bracket + 1, shape.size() - bracket - 2));
                shape = shape.substr(0, bracket);
                if (!index.has_value() || *index < 0 || *index > 15) fail("\"" + text + "\" has no such element");
                const auto element = static_cast<uint32_t>(*index);
                if (shape == ".b") return vector.b(element);
                if (shape == ".h") return vector.h(element);
                if (shape == ".s") return vector.s(element);
                if (shape == ".d") return vector.d(element);
                return std::nullopt;
            }
            if (shape == ".8b") return vector.b8();
            if (shape == ".16b") return vector.b16();
            if (shape == ".4h") return vector.h4();
            if (shape == ".8h") return vector.h8();
            if (shape == ".2s") return vector.s2();
            if (shape == ".4s") return vector.s4();
            if (shape == ".2d") return vector.d2();
            return std::nullopt;
        }

        std::optional<Operand> parse_register(const std::string& text) {
            if (text == "sp") return a64::sp;
            if (text == "wsp") return a64::wsp;
            if (text == "xzr") return a64::xzr;
            if (text == "wzr") return a64::wzr;
            if (text == "fp") return a64::x29;
            if (text == "lr") return a64::x30;
            if (text.size() < 2 || std::string_view("xwbhsdqv").find(text[0]) == std::string_view::npos) return std::nullopt;

            uint32_t number = 0;
            const char* const digits = text.data() + 1;
            const char* const end = text.data() + text.size();
            const auto parsed = std::from_chars(digits, end, number);
            if (parsed.ec != std::errc()) return std::nullopt;
            const bool is_general = text[0] == 'x' || text[0] == 'w';
            if (text[0] == 'v') {
                return number <= 31 ? parse_vector_register(text, number, std::string_view(parsed.ptr, static_cast<size_t>(end - parsed.ptr))) : std::nullopt;
            }
            if (parsed.ptr != end || number > (is_general ? 30U : 31U)) return std::nullopt;
            switch (text[0]) {
                case 'x': return a64::x(number);
                case 'w': return a64::w(number);
                case 'b': return a64::VecB(number);
                case 'h': return a64::VecH(number);
                case 's': return a64::VecS(number);
                case 'd': return a64::VecD(number);
                default: return a64::VecV(number);
            }
        }

        // Reads "lsl #2" and "sxtw". The amount defaults to zero.
        std::optional<Shift> parse_shift(const std::string& text) {
            const auto name_end = text.find_first_of(" \t#");
            const auto operation = parse_shift_name(text.substr(0, name_end));
            if (!operation.has_value()) return std::nullopt;
            if (name_end == std::string::npos) return Shift(*operation, 0);
            const auto amount = parse_integer(trimmed_lowercase(std::string_view(text).substr(name_end)));
            if (!amount.has_value() || *amount < 0 || *amount > 63) fail("\"" + text + "\" is not a valid shift");
            return Shift(*operation, static_cast<uint32_t>(*amount));
        }

        int32_t memory_offset(const std::string& text) {
            const auto offset = parse_integer(text);
            if (!offset.has_value() || *offset < INT32_MIN || *offset > INT32_MAX) fail("\"" + text + "\" is not a valid offset");
            return static_cast<int32_t>(*offset);
        }

        Operand parse_memory(std::string text) {
            const bool writes_back = text.back() == '!';
            if (writes_back) text.pop_back();
            if (text.back() != ']') fail("\"" + text + "\" is missing its closing bracket");
            const auto parts = split_operands(std::string_view(text).substr(1, text.size() - 2));
            const auto base = parts.empty() ? std::nullopt : parse_register(parts[0]);
            if (!base.has_value() || !base->as<asmjit::BaseReg>().isGp() || !base->as<a64::Gp>().isGpX()) {
                fail("\"" + text + "\" needs a 64-bit register as its base");
            }
            const a64::Gp& base_register = base->as<a64::Gp>();
            Mem memory(base_register);
            if (parts.size() > 1) {
                if (const auto index = parse_register(parts[1])) {
                    if (writes_back || !index->as<asmjit::BaseReg>().isGp()) fail("\"" + text + "\" is not a valid address");
                    const auto shift = parts.size() > 2 ? parse_shift(parts[2]) : std::nullopt;
                    if (parts.size() > 3 || (parts.size() == 3 && !shift.has_value())) fail("\"" + text + "\" is not a valid address");
                    memory = shift.has_value() ? Mem(base_register, index->as<a64::Gp>(), *shift) : Mem(base_register, index->as<a64::Gp>());
                    return memory;
                }
                if (parts.size() > 2) fail("\"" + text + "\" is not a valid address");
                memory.setOffset(memory_offset(parts[1]));
            }
            if (writes_back) memory.setOffsetMode(OffsetMode::kPreIndex);
            return memory;
        }

        // AsmJit's own lookup from a name returns the wrong instruction for many arm64 names, and
        // its general and vector forms share a name. This lists every instruction with that name.
        const std::vector<asmjit::InstId>& instructions_named(const std::string& name) {
            static const auto instructions_by_name = [] {
                std::unordered_map<std::string, std::vector<asmjit::InstId>> instructions;
                asmjit::String text;
                for (asmjit::InstId instruction = 1; instruction < a64::Inst::_kIdCount; ++instruction) {
                    text.clear();
                    if (asmjit::InstAPI::instIdToString(asmjit::Arch::kAArch64, instruction, text) == asmjit::kErrorOk) {
                        instructions[text.data()].push_back(instruction);
                    }
                }
                return instructions;
            }();
            static const std::vector<asmjit::InstId> none;
            const auto found = instructions_by_name.find(name);
            return found == instructions_by_name.end() ? none : found->second;
        }

        std::optional<int64_t> parse_prefetch(std::string_view text) {
            static constexpr std::array<std::string_view, 3> kinds = {{ "pld", "pli", "pst" }};
            if (text.size() != 9 || text[3] != 'l' || text[4] < '1' || text[4] > '3') return std::nullopt;
            const auto kind = std::find(kinds.begin(), kinds.end(), text.substr(0, 3));
            const std::string_view policy = text.substr(5);
            if (kind == kinds.end() || (policy != "keep" && policy != "strm")) return std::nullopt;
            return (kind - kinds.begin()) * 8 + (text[4] - '1') * 2 + (policy == "strm" ? 1 : 0);
        }

        bool is_general_register(const Operand& operand, bool is_64_bit) {
            if (!operand.isReg() || !operand.as<asmjit::BaseReg>().isGp()) return false;
            return is_64_bit ? operand.as<a64::Gp>().isGpX() : operand.as<a64::Gp>().isGpW();
        }

        // Reads "{v0.4s, v1.4s}" and "{v0.s, v1.s}[2]".
        std::vector<Operand> parse_register_list(const std::string& text) {
            const auto end = text.find('}');
            if (end == std::string::npos) fail("\"" + text + "\" is missing its closing brace");
            const std::string element = trimmed_lowercase(std::string_view(text).substr(end + 1));
            std::vector<Operand> registers;
            for (const auto& piece : split_operands(std::string_view(text).substr(1, end - 1))) {
                const auto found = parse_register(piece + element);
                if (!found.has_value()) fail("\"" + text + "\" is not a register list this assembler knows");
                registers.push_back(*found);
            }
            return registers;
        }

        // "add x0, x1, w2, sxtw" extends a 32-bit register. AsmJit wants its 64-bit name.
        void widen_extended_register(std::vector<Operand>& operands, const std::string& last_piece) {
            const auto shift = parse_shift(last_piece);
            if (!shift.has_value() || shift->op() < ShiftOp::kUXTB || operands.size() < 3) return;
            Operand& extended = operands[operands.size() - 2];
            if (is_general_register(operands.front(), true) && is_general_register(extended, false)) {
                extended = extended.as<a64::Gp>().x();
            }
        }

        // Bitwise immediates of the 32-bit form are written with their sign, as in "and w0, w0, #-2".
        bool uses_only_32_bit_registers(const std::vector<Operand>& operands) {
            return !operands.empty() && std::all_of(operands.begin(), operands.end(), [](const Operand& operand) {
                return operand.isReg() && operand.as<asmjit::BaseReg>().isGp() && operand.as<a64::Gp>().isGpW();
            });
        }
    }

    arm64_statement_encoder::arm64_statement_encoder(asmjit::a64::Assembler& emitter)
        : emitter(emitter) {}

    void arm64_statement_encoder::encode(std::string_view statement) {
        const std::string text = trimmed_lowercase(statement);
        const auto name_end = std::min(text.find_first_of(" \t"), text.size());
        std::string name = text.substr(0, name_end);
        const auto pieces = split_operands(std::string_view(text).substr(name_end));

        std::optional<CondCode> branch_condition;
        if (name.size() == 4 && name.compare(0, 2, "b.") == 0) {
            branch_condition = parse_condition(name.substr(2));
            if (!branch_condition.has_value()) fail("\"" + name + "\" has no such condition");
            name = "b";
        }
        const bool is_page_address = name == "adrp";
        // AsmJit encodes the rotation of this one wrong.
        const bool is_encoded_wrong = name == "xar";
        static const std::vector<asmjit::InstId> none;
        const auto& candidates = is_encoded_wrong ? none : instructions_named(name);
        if (candidates.empty()) fail("\"" + name + "\" is not an instruction this assembler knows");

        // These name an address, which AsmJit expects relative to where the code starts.
        const bool names_an_address = name == "b" || name == "bl" || name == "adr" || is_page_address || name == "cbz" || name == "cbnz"
            || name == "tbz" || name == "tbnz";

        std::vector<Operand> operands;
        for (size_t index = 0; index < pieces.size(); ++index) {
            const std::string& piece = pieces[index];
            const bool is_last = index + 1 == pieces.size();
            if (piece.empty()) fail("\"" + text + "\" has an empty operand");
            if (piece.front() == '[') {
                Operand memory = parse_memory(piece);
                // "[x1], #8" moves the base after the access.
                if (index + 2 == pieces.size() && piece.back() == ']') {
                    if (memory.as<Mem>().hasIndex() || memory.as<Mem>().offset() != 0) fail("\"" + text + "\" is not a valid address");
                    memory.as<Mem>().setOffset(memory_offset(pieces[index + 1]));
                    memory.as<Mem>().setOffsetMode(OffsetMode::kPostIndex);
                    operands.push_back(memory);
                    break;
                }
                operands.push_back(memory);
                continue;
            }
            if (piece.front() == '{') {
                const auto registers = parse_register_list(piece);
                operands.insert(operands.end(), registers.begin(), registers.end());
                continue;
            }
            if (const auto found = parse_register(piece)) {
                operands.push_back(*found);
                continue;
            }
            if (is_last && names_an_address) {
                const auto address = parse_integer(piece);
                if (!address.has_value()) fail("\"" + piece + "\" is not an address");
                operands.push_back(Imm(*address));
                continue;
            }
            if (const auto value = parse_integer(piece)) {
                const bool is_negative_32_bit = uses_only_32_bit_registers(operands) && *value < 0 && *value >= INT32_MIN
                    && (name == "and" || name == "ands" || name == "orr" || name == "eor" || name == "tst");
                operands.push_back(Imm(is_negative_32_bit ? static_cast<int64_t>(static_cast<uint32_t>(*value)) : *value));
                continue;
            }
            if (const auto decimal = parse_decimal(piece)) {
                operands.push_back(Imm(*decimal));
                continue;
            }
            if (const auto shift = parse_shift(piece)) {
                operands.push_back(Imm(*shift));
                continue;
            }
            if (const auto prefetch = name == "prfm" && index == 0 ? parse_prefetch(piece) : std::nullopt) {
                operands.push_back(Imm(*prefetch));
                continue;
            }
            if (const auto condition = parse_condition(piece)) {
                operands.push_back(Imm(*condition));
                continue;
            }
            fail("\"" + piece + "\" is not an operand this assembler knows");
        }
        if (operands.size() > maximum_operands) fail("\"" + text + "\" has too many operands");

        if (!pieces.empty()) widen_extended_register(operands, pieces.back());
        if ((name == "cmp" || name == "cmn") && operands.size() == 3 && operands[1].isImm() && pieces.back() == "lsl #12") {
            operands[1] = Imm(operands[1].as<Imm>().value() << 12);
            operands.pop_back();
        }
        if (name == "ret" && operands.empty()) operands.push_back(a64::x30);

        constexpr size_t instruction_size = 4;
        const size_t start = emitter.offset();
        bool is_out_of_reach = false;
        for (const asmjit::InstId candidate : candidates) {
            const asmjit::InstId instruction = branch_condition.has_value() ? BaseInst::composeARMInstId(candidate, *branch_condition) : candidate;
            const asmjit::Error error = emitter.emitOpArray(instruction, operands.data(), operands.size());
            if (error == asmjit::kErrorOk) {
                // AsmJit splits a large constant over several instructions, which a caller would not expect.
                if (emitter.offset() != start + instruction_size) fail("\"" + text + "\" does not fit in one instruction. Use movz and movk");
                correct_signed_load(name, operands);
                return;
            }
            is_out_of_reach = is_out_of_reach || error == asmjit::kErrorInvalidDisplacement || error == asmjit::kErrorRelocOffsetOutOfRange;
        }
        if (names_an_address && is_out_of_reach) fail("\"" + text + "\" is out of reach from this address");
        fail("\"" + text + "\" is not valid: these operands do not fit this instruction");
    }

    // AsmJit mixes up the 32-bit and 64-bit register forms of "ldrsb w0, [x1], #1".
    void arm64_statement_encoder::correct_signed_load(std::string_view name, const std::vector<asmjit::Operand>& operands) {
        constexpr uint32_t loads_32_bit_register = 1U << 22;
        if (name != "ldrsb" && name != "ldrsh") return;
        if (!operands[1].as<Mem>().isPreOrPost()) return;
        uint32_t encoded = 0;
        uint8_t* const instruction = emitter.bufferPtr() - sizeof(encoded);
        std::memcpy(&encoded, instruction, sizeof(encoded));
        encoded = is_general_register(operands.front(), false) ? encoded | loads_32_bit_register : encoded & ~loads_32_bit_register;
        std::memcpy(instruction, &encoded, sizeof(encoded));
    }
}
