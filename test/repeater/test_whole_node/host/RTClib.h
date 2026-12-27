#pragma once
#include <cstdint>
#include <ctime>
class DateTime { tm t; uint32_t u; public: DateTime(uint32_t x=0):u(x){time_t q=x; gmtime_r(&q,&t);} int hour()const{return t.tm_hour;} int minute()const{return t.tm_min;} int second()const{return t.tm_sec;} int day()const{return t.tm_mday;} int month()const{return t.tm_mon+1;} int year()const{return t.tm_year+1900;} uint32_t unixtime()const{return u;} };
