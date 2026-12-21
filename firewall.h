#pragma once
#include <string>

namespace Firewall {
    bool isAdministrator();
    bool validIPv4(const std::string& ip);
    bool validPort(int port);
    void showStatus();
    bool blockIP(const std::string& ip);
    bool allowIP(const std::string& ip);
    bool validWebsite(const std::string& input);
    bool blockWebsite(const std::string& input);
    bool allowWebsite(const std::string& input);
    void viewBlockedWebsites();
    bool blockTCPPort(int port);
    void viewProjectRules();
    bool deleteProjectRule(const std::string& ruleName);
    bool enableBlockedLogging();
    bool addAutomaticBlock(const std::string& ip);
}
