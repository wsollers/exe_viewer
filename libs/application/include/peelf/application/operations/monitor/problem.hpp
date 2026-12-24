#pragma once

#include <peelf/foundation/error.hpp>

#include <string>

namespace viewer::monitor {

/// What a person can do with an error. Sampling reports short stable codes such as
/// `process.not_captured`; every other message is already a sentence and stays as it is.
[[nodiscard]] std::string problem_text(const peelf::Error& error);

} // namespace viewer::monitor
