#pragma once
#include <string>
#include <windows.h>





bool ClaimRatInstance();

void ReleaseRatInstance();

void InstallRatPersistence();

std::string RatPersistPath();


void SetRatDllMode(HMODULE mod);
bool RatIsDll();
HMODULE RatSelfModule();

std::string RatDllPersistPath();

void InstallRatDllPersistence();

void RunRat(const std::string& user, const std::string& host);
