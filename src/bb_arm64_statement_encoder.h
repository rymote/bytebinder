/*
 * bytebinder - A C++ Library for Low-Level Memory Manipulation
 *
 * Authors: Péter Marton, Jovan Ivanovic
 * License: BSD 3-Clause
 */

#pragma once

#include <asmjit/a64.h>

#include <string_view>
#include <vector>

namespace bytebinder {
    /**
     * @brief Reads one arm64 statement and emits it. AsmJit encodes arm64 but
     *        only reads x86 text, so the reading is done here.
     */
    class arm64_statement_encoder {
    public:
        explicit arm64_statement_encoder(asmjit::a64::Assembler& emitter);

        /// @throws memory_operation_exception when the statement is not valid.
        void encode(std::string_view statement);

    private:
        void correct_signed_load(std::string_view name, const std::vector<asmjit::Operand>& operands);

        asmjit::a64::Assembler& emitter;
    };
}
