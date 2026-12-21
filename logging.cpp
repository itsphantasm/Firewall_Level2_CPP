#define NOMINMAX
#include "logging.h"
#include <windows.h>
#include <fstream>
#include <iostream>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <vector>
#include <algorithm>

namespace {
    std::string timestamp() {
        auto now = std::chrono::system_clock::now();
        std::time_t t = std::chrono::system_clock::to_time_t(now);
        std::tm tm{};
#if defined(_MSC_VER)
        localtime_s(&tm, &t);
#else
        if (std::tm* p = std::localtime(&t)) tm = *p;
#endif
        std::ostringstream out;
        out << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
        return out.str();
    }
}

namespace Logging {
    std::string applicationLogPath() { return "logs/security_log.txt"; }

    void ensureLogDirectory() {
        CreateDirectoryA("logs", nullptr);
    }

    void writeEvent(const std::string& eventType, const std::string& sourceIP, const std::string& details) {
        ensureLogDirectory();
        std::ofstream out(applicationLogPath(), std::ios::app);
        if (out) out << timestamp() << " | " << eventType << " | " << sourceIP << " | " << details << '\n';
    }

    void showApplicationLog(int lastN) {
        std::ifstream in(applicationLogPath());
        if (!in) { std::cout << "No application log yet.\n"; return; }
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(in, line)) lines.push_back(line);
        int start = std::max(0, static_cast<int>(lines.size()) - lastN);
        std::cout << "\n--- Last application security events ---\n";
        for (int i = start; i < static_cast<int>(lines.size()); ++i) std::cout << lines[i] << '\n';
    }
}