#ifndef CONTRACT_H
#define CONTRACT_H

#include <stdint.h>
#include <stddef.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;

typedef int8_t i8;
typedef int16_t i16;
typedef int32_t i32;

#define MAXMSGSIZE 0x10000

typedef enum : u8 
{
    MESSAGE_RESPOND = 0,
    MESSAGE_IGNORE,
} MessageResult;

typedef enum : u8
{
    IPV4,
    IPV6,
} AddressType;

typedef struct
{
    AddressType type;
    u8 ipv4[4];
    u8 ipv6[16];
    u16 port;
} Address;

typedef struct
{
    u8 data[MAXMSGSIZE];
    size_t len;
} Message;

MessageResult processMessage(Message* input, Address* source, Message* output);
// TODO: log

#endif
