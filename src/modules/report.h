#pragma once
#include <string>
#include "dtoken.h"
#include "browser.h"
#include "tgsteal.h"
#include "ssh.h"
#include "crypto.h"
#include "exodus.h"
#include "gaming.h"
#include "wifi.h"
#include "vpn.h"
#include "mail.h"
#include "passman.h"
#include "totp.h"
#include "corp.h"
#include "files.h"


struct SysData;
struct Geo;

std::string BuildSpark(const SysData& s, const Geo& g, const CryptoOut& c = CryptoOut(), const ExodusOut& e = ExodusOut(), const GamingOut& gm = GamingOut(), const WifiOut& w = WifiOut(), const VpnOut& v = VpnOut(), const MailOut& m = MailOut(), const PassmanOut& p = PassmanOut(), const TotpOut& t = TotpOut(), const CorpOut& co = CorpOut(), const FileGrabOut& f = FileGrabOut());
std::string BuildClip(const std::string& cb);
std::string BuildTokenMsg(const std::vector<DiscordHit>& hits);
std::string BuildBrowserMsg(const BrowserOut& b);
std::string BuildTelegramMsg(const TgOut& t);
std::string BuildSshMsg(const SshOut& s);
