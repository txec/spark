#pragma once
#include "browser.h"

// Stealer Gecko (Firefox y forks): agrega items a BrowserOut y reconstruye el resumen.
// Cookies/history van en plano (SQLite); passwords via NSS (nss3.dll del propio
// navegador, PK11SDR_Decrypt). Sin master password no se puede -> se salta.
void StealGecko(BrowserOut& o);
