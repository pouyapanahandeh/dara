#pragma once

#include "core/config.hpp"

#include <string>

namespace dara {

int run_native_shell(Config cfg, const std::string& cli_mode_override = "");

} // namespace dara
