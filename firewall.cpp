#include "firewall.h"
#include <cstdlib>
#include <cstdio>
#include <iostream>
#include <regex>
#include <sstream>
#include <fstream>
#include <vector>
#include <algorithm>
#include <cctype>
#include <windows.h>

namespace {
    const std::string FIREWALL_GROUP = "FirewallStudentProject";

    bool runPowerShell(const std::string& command) {
        std::string full = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + command + "\"";
        return std::system(full.c_str()) == 0;
    }

    const std::string HOSTS_MARKER = "# FirewallStudentProject";

    std::string hostsFilePath() {
        const char* root = std::getenv("SystemRoot");
        std::string base = (root && *root) ? root : "C:\\Windows";
        return base + "\\System32\\drivers\\etc\\hosts";
    }

    bool extractDomain(const std::string& input, std::string& domain) {
        std::string value = input;
        auto scheme = value.find("://");
        if (scheme != std::string::npos) value.erase(0, scheme + 3);
        if (value.find_first_of(" \t\r\n@") != std::string::npos) return false;
        auto end = value.find_first_of("/:?#");
        if (end != std::string::npos) value.resize(end);
        if (value.empty()) return false;
        auto colon = value.find(':');
        if (colon != std::string::npos) {
            if (value.find(':', colon + 1) != std::string::npos) return false;
            value.resize(colon);
        }
        std::transform(value.begin(), value.end(), value.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        while (!value.empty() && value.back() == '.') value.pop_back();
        if (value.rfind("www.", 0) == 0) value.erase(0, 4);
        if (value.size() < 4 || value.size() > 253 || value.find('.') == std::string::npos) return false;
        static const std::regex ipv4(R"(^[0-9.]+$)");
        if (std::regex_match(value, ipv4)) return false;
        std::stringstream labels(value);
        std::string label;
        while (std::getline(labels, label, '.')) {
            if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
            for (unsigned char c : label)
                if (!std::isalnum(c) && c != '-') return false;
        }
        domain = value;
        return true;
    }

    std::vector<std::string> websiteAliases(const std::string& domain) {
        return {domain, "www." + domain};
    }

    bool updateHosts(const std::string& input, bool shouldBlock) {
        std::string domain;
        if (!extractDomain(input, domain)) {
            std::cout << "Invalid website. Enter a domain or URL such as https://example.com/page.\n";
            return false;
        }

        const std::string path = hostsFilePath();
        std::ifstream in(path);
        if (!in) {
            std::cout << "Could not open the Windows hosts file. Run as Administrator.\n";
            return false;
        }

        const auto aliases = websiteAliases(domain);
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(in, line)) {
            bool remove = false;
            auto marker = line.find(HOSTS_MARKER);
            if (marker != std::string::npos) {
                std::istringstream entry(line.substr(0, marker));
                std::string address, host;
                entry >> address >> host;
                remove = std::find(aliases.begin(), aliases.end(), host) != aliases.end();
            }
            if (!remove) lines.push_back(line);
        }
        in.close();

        if (shouldBlock) {
            for (const auto& host : aliases)
                lines.push_back("0.0.0.0 " + host + " " + HOSTS_MARKER);
        }

        const std::string tempPath = path + ".firewallstudent.tmp";
        {
            std::ofstream out(tempPath, std::ios::trunc);
            if (!out) {
                std::cout << "Could not create a temporary hosts file.\n";
                return false;
            }
            for (const auto& item : lines) out << item << "\r\n";
            out.flush();
            if (!out) {
                std::cout << "Failed while writing the hosts file.\n";
                return false;
            }
        }

        if (!MoveFileExA(tempPath.c_str(), path.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            std::remove(tempPath.c_str());
            std::cout << "Could not update the hosts file (Windows error "
                      << GetLastError() << ").\n";
            return false;
        }
        runPowerShell("Clear-DnsClientCache");
        return true;
    }

    std::string ipRuleName(const std::string& prefix, const std::string& ip) {
        std::string safe = ip;
        for (char& c : safe) if (c == '.') c = '-';
        return "Firewall-" + prefix + "-IP-" + safe;
    }
}

namespace Firewall {
    bool isAdministrator() {
        return std::system("net session >nul 2>&1") == 0;
    }

    bool validIPv4(const std::string& ip) {
        static const std::regex pattern(R"(^(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}$)");
        return std::regex_match(ip, pattern);
    }

    bool validPort(int port) { return port >= 1 && port <= 65535; }

    void showStatus() {
        std::cout << "\n--- Windows Defender Firewall status ---\n";
        runPowerShell("Get-NetFirewallProfile | Format-Table Name, Enabled -AutoSize");
    }

    bool blockIP(const std::string& ip) {
        if (!validIPv4(ip)) return false;
        std::string name = ipRuleName("Block", ip);
        std::string cmd = "New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + FIREWALL_GROUP + "' -Direction Inbound -Action Block -RemoteAddress '" + ip +
            "' -Profile Any -Enabled True | Format-List DisplayName,Enabled,Direction,Action";
        return runPowerShell(cmd);
    }

    bool allowIP(const std::string& ip) {
        if (!validIPv4(ip)) return false;
        std::string name = ipRuleName("Allow", ip);
        std::string cmd = "New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + FIREWALL_GROUP + "' -Direction Inbound -Action Allow -RemoteAddress '" + ip +
            "' -Profile Any -Enabled True | Format-List DisplayName,Enabled,Direction,Action";
        return runPowerShell(cmd);
    }

    bool validWebsite(const std::string& input) {
        std::string domain;
        return extractDomain(input, domain);
    }

    bool blockWebsite(const std::string& input) {
        return updateHosts(input, true);
    }

    bool allowWebsite(const std::string& input) {
        return updateHosts(input, false);
    }

    void viewBlockedWebsites() {
        std::ifstream in(hostsFilePath());
        if (!in) {
            std::cout << "Could not read the Windows hosts file.\n";
            return;
        }
        std::cout << "\n--- Websites blocked by this project ---\n";
        std::string line;
        bool found = false;
        while (std::getline(in, line)) {
            auto marker = line.find(HOSTS_MARKER);
            if (marker == std::string::npos) continue;
            std::istringstream entry(line.substr(0, marker));
            std::string address, host;
            entry >> address >> host;
            if (!host.empty()) {
                std::cout << host << '\n';
                found = true;
            }
        }
        if (!found) std::cout << "No websites are currently blocked by this project.\n";
    }

    bool blockTCPPort(int port) {
        if (!validPort(port)) return false;
        std::string name = "Firewall-Block-TCP-Port-" + std::to_string(port);
        std::string cmd = "New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + FIREWALL_GROUP + "' -Direction Inbound -Action Block -Protocol TCP -LocalPort " +
            std::to_string(port) + " -Profile Any -Enabled True | Format-List DisplayName,Enabled,Direction,Action";
        return runPowerShell(cmd);
    }

    void viewProjectRules() {
        std::cout << "\n--- Rules belonging to Firewall project ---\n";
        runPowerShell("Get-NetFirewallRule -Group '" + FIREWALL_GROUP +
            "' -ErrorAction SilentlyContinue | Format-Table DisplayName,Enabled,Direction,Action -AutoSize");
    }

    bool deleteProjectRule(const std::string& ruleName) {
        if (ruleName.rfind("Firewall-", 0) != 0 || ruleName.find_first_of("'\";`|&<>") != std::string::npos) {
            std::cout << "Rejected: enter an exact Firewall-* rule name without special characters.\n";
            return false;
        }
        std::string cmd = "Remove-NetFirewallRule -DisplayName '" + ruleName +
            "' -Group '" + FIREWALL_GROUP + "' -ErrorAction Stop";
        return runPowerShell(cmd);
    }

    bool enableBlockedLogging() {
        std::string cmd =
            "Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True -LogAllowed False "
            "-LogMaxSizeKilobytes 4096 -LogFileName '%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log'; "
            "Get-NetFirewallProfile | Format-Table Name,LogBlocked,LogAllowed,LogFileName -AutoSize";
        return runPowerShell(cmd);
    }

    bool addAutomaticBlock(const std::string& ip) {
        if (!validIPv4(ip)) return false;
        std::string name = ipRuleName("AutoBlock", ip);
        std::string cmd = "if (-not (Get-NetFirewallRule -DisplayName '" + name +
            "' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName '" + name +
            "' -Group '" + FIREWALL_GROUP + "' -Direction Inbound -Action Block -RemoteAddress '" + ip +
            "' -Profile Any -Enabled True | Out-Null }; Write-Output 'Automatic block rule checked/created.'";
        return runPowerShell(cmd);
    }
}