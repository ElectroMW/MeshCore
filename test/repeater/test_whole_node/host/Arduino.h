// The Arduino core, as far as the repeater uses it, on a PC. Time only passes when a test says so.
#pragma once
#ifdef __cplusplus
#include <string>
#include <cstdint>
#include <cmath>
#include <cstdlib>
#include <algorithm>
#include "Stream.h"
using std::isnan; template<class A,class B> auto min(A a,B b)->decltype(a+b){return a<b?a:b;} template<class A,class B> auto max(A a,B b)->decltype(a+b){return a>b?a:b;}
typedef uint8_t byte; typedef bool boolean;
#define PROGMEM
#define pgm_read_byte(p) (*(const uint8_t*)(p))
#define pgm_read_dword(p) (*(const uint32_t*)(p))
#define F(x) x
#define INPUT 0
#define OUTPUT 1
#define HIGH 1
#define LOW 0
#ifndef constrain
#define constrain(v,l,h) ((v)<(l)?(l):(v)>(h)?(h):(v))
#endif
inline uint32_t g_ms=0;
inline unsigned long millis(){return g_ms;} inline unsigned long micros(){return g_ms*1000ul;}
inline void delay(uint32_t m){g_ms+=m;} inline void yield(){}
inline long random(long a,long b){return b>a? a+rand()%(b-a):a;} inline long random(long b){return random(0,b);}
inline void randomSeed(unsigned long s){srand(s);}
inline void pinMode(int,int){} inline void digitalWrite(int,int){} inline int digitalRead(int){return 0;}
inline char* ltoa(long v,char*s,int b){ sprintf(s,b==16?"%lx":"%ld",v);return s;}
struct HostSerial : public Stream { std::string out; using Print::write; using Print::print; size_t write(uint8_t c) override {out+=(char)c;return 1;}
 size_t print(int v,int=DEC) override {out+=std::to_string(v);return 1;} void println(){out+="\n";} template<class T> void println(T v){print(v);out+="\n";} void begin(long){} };
#include <string>
extern HostSerial Serial;
#endif
