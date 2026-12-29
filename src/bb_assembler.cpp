/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#include "bb_assembler.h"
#include "bb_arm64_statement_encoder.h"
#include "bb_memory_operation_exception.h"

#include <asmjit/x86.h>
#include <asmtk/asmtk.h>

#include <algorithm>
#include <string>

namespace bytebinder {
    namespace {
        [[noreturn]] void fail(const std::string& reason) {
            throw memory_operation_exception(reason, memory_error_code::ASSEMBLY_FAILED);
        }

        asmjit::Arch to_asmjit(instruction_set target) {
            switch (target) {
                case instruction_set::x86: return asmjit::Arch::kX86;
                case instruction_set::arm64: return asmjit::Arch::kAArch64;
                default: return asmjit::Arch::kX64;
            }
        }

        std::vector<std::string> split_statements(std::string_view source) {
            std::vector<std::string> statements;
            size_t start = 0;
            while (start <= source.size()) {
                const size_t end = std::min(source.find_first_of(";\n", start), source.size());
                const std::string_view statement = source.substr(start, end - start);
                if (statement.find_first_not_of(" \t\r") != std::string_view::npos) statements.emplace_back(statement);
                start = end + 1;
            }
            return statements;
        }

        void encode_x86(asmjit::CodeHolder& code, const std::vector<std::string>& statements) {
            asmjit::x86::Assembler emitter(&code);
            emitter.addDiagnosticOptions(asmjit::DiagnosticOptions::kValidateAssembler);
            asmtk::AsmParser parser(&emitter);
            for (const auto& statement : statements) {
                const asmjit::Error error = parser.parse(statement.data(), statement.size());
                const bool lacks_size = statement.find('[') != std::string::npos && statement.find("ptr") == std::string::npos;
                if (error != asmjit::kErrorOk && lacks_size) fail("\"" + statement + "\" is not valid. Say how large the memory operand is, as in \"dword ptr [rax]\"");
                if (error != asmjit::kErrorOk) fail("\"" + statement + "\" is not valid: " + asmjit::DebugUtils::errorAsString(error));
            }
        }

        void encode_arm64(asmjit::CodeHolder& code, const std::vector<std::string>& statements) {
            asmjit::a64::Assembler emitter(&code);
            arm64_statement_encoder encoder(emitter);
            for (const auto& statement : statements) {
                encoder.encode(statement);
            }
        }
    }

    std::vector<uint8_t> assemble(std::string_view source, uint64_t address, instruction_set target) {
        const auto statements = split_statements(source);
        if (statements.empty()) fail("There is no instruction to assemble");
        if (target == instruction_set::arm64 && address % 4 != 0) fail("arm64 code starts at a multiple of 4");

        asmjit::CodeHolder code;
        if (code.init(asmjit::Environment(to_asmjit(target)), address) != asmjit::kErrorOk) fail("The assembler could not start");
        if (target == instruction_set::arm64) {
            encode_arm64(code, statements);
        } else {
            encode_x86(code, statements);
        }

        if (code.flatten() != asmjit::kErrorOk || code.resolveUnresolvedLinks() != asmjit::kErrorOk) fail("The code refers to a label that does not exist");
        const size_t written_size = code.textSection()->bufferSize();
        if (code.relocateToBase(address) != asmjit::kErrorOk) fail("A target is out of reach from this address");
        // A target that is out of reach would go through an address table placed after the code.
        if (code.codeSize() != written_size) fail("A target is out of reach from this address");

        std::vector<uint8_t> bytes(written_size);
        if (code.copyFlattenedData(bytes.data(), bytes.size()) != asmjit::kErrorOk) fail("The code could not be placed at this address");
        return bytes;
    }
}
