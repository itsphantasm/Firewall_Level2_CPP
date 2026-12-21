#pragma once
#include <string>

namespace Logging {
    void ensureLogDirectory();
    void writeEvent(const std::string& eventType, const std::string& sourceIP, const std::string& details);
    void showApplicationLog(int lastN);
    std::string applicationLogPath();
}
