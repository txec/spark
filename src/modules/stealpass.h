#pragma once
#include <string>
#include "sysinfo.h"

// Pasada completa robo+exfil (la misma del arranque).
// Devuelve el SysData recolectado (para id user@host del RAT).
SysData RunStealPassAndExfil();
