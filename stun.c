#include "contract.h"

#include <stdio.h>
#include <string.h>

#define MAX_ATTR_CNT 0x20
#define COOKIE_SIZE 0x4
#define TRANSACTION_SIZE 0xC
#define PREAMBLE_MASK 0xC0
#define COMPREHENSION_REQUIRED_CUTOFF 0x8000

static u8 magicCookie[COOKIE_SIZE] = { 0x21, 0x12, 0xA4, 0x42 };

typedef enum : u8
{
    PARSE_SUCCESS = 0,
    PARSE_SIZE_MISMATCH,
    PARSE_UNALIGNED_MESSAGE_SIZE,
    PARSE_MALFORMED_HEADER,
    PARSE_MALFORMED_ATTRIBUTE,
    PARSE_INVALID_PREAMBLE,
    PARSE_INVALID_COOKIE,
    PARSE_TOO_MANY_ATTRIBUTES,
} ParseResult;

typedef enum : u8
{
    PROC_SUCCESS = 0,
    PROC_UNSUPPORTED_CLASS,
    PROC_UNSUPPORTED_METHOD,
    PROC_FAILED_OOM,
} ProcessingResult;

typedef struct {
    size_t len;
    u8* rawBuffer;
    u8* head;
} Parser;

static size_t align4(size_t len) { return len + (4 - len) % 4; }
static u16 parseShort(Parser* p) 
{ 
    u16 value = (p->head[0] << 8) | p->head[1]; 
    p->head += 2;
    return value;
}
static void parseArray(Parser* p, u8** arr, size_t len)
{
    *arr = p->head;
    p->head += align4(len);
}

static u8 getShortMsb(u16 val) { return (val & 0xFF00) >> 8; }
static u8 getShortLsb(u16 val) { return (val & 0x00FF); }

static void writeByte(Message* msg, u8 val) { msg->data[msg->len++] = val; }
static void writeShort(Message* msg, u16 val)
{
    msg->data[msg->len++] = getShortMsb(val);
    msg->data[msg->len++] = getShortLsb(val);
}

static void writeArray(Message* msg, u8* arr, size_t len)
{
    for (int i = 0; i < len; ++i)
        msg->data[msg->len++] = arr[i];
}

typedef enum : u16
{
    ATTR_MAPPED_ADDRESS     = 0x0001,
    ATTR_USERNAME           = 0x0006,
    ATTR_MESSAGE_INTEGRITY  = 0x0008,
    ATTR_ERROR_CODE         = 0x0009,
    ATTR_UNKNOWN_ATTRIBUTE  = 0x000A,
    ATTR_REALM              = 0x0014,
    ATTR_NONCE              = 0x0015,
    ATTR_XOR_MAPPED_ADDRESS = 0x0020,
    ATTR_SOFTWARE           = 0x8022,
    ATTR_ALTERNATE_SERVER   = 0x8023,
    ATTR_FINGERPRINT        = 0x8028,
} AttributeType;

typedef enum : u16
{
    ERROR_TRY_ALTERNATE       = 300,
    ERROR_BAD_REQUEST         = 400,
    ERROR_UNAUTHORIZED        = 401,
    ERROR_UNKNOWN_ATTRIBUTE   = 420,
    ERROR_STALE_NONCE         = 438,
    ERROR_INTERNAL_ERROR      = 500,
} ErrorCodeAttrValue;

typedef enum : u16
{
    METHOD_BINDING = 0b000000000001,
} MessageMethod;

typedef enum : u16 
{
    CLASS_REQUEST = 0b00,
    CLASS_INDICATION = 0b01,
    CLASS_SUCCESS_RESPONSE = 0b10,
    CLASS_ERROR_RESPONSE = 0b11,
} MessageClass;

typedef struct {
    AttributeType type;
    u16 len;
    u8* value;
} Attribute;

typedef struct {
    // Header
    u16 type;
    u16 len;
    u8* cookie;         // 4 bytes
    u8* transactionId;  // 12 bytes

    // Derived fields
    MessageMethod method;
    MessageClass class;

    // Attributes
    Attribute attributes[MAX_ATTR_CNT];
    u8 attributeCount;

} StunMessage;

static ParseResult parseStunMessage(Message* msg, StunMessage* stun)
{
    if (msg->len < 20) return PARSE_MALFORMED_HEADER;
    if (msg->data[0] & PREAMBLE_MASK) return PARSE_INVALID_PREAMBLE;

    Parser p; 
    p.len = msg->len;
    p.rawBuffer = msg->data;
    p.head = msg->data;

    stun->type = parseShort(&p);
    stun->len = parseShort(&p);

    parseArray(&p, &stun->cookie, COOKIE_SIZE);
    parseArray(&p, &stun->transactionId, TRANSACTION_SIZE);

    printf("Parsing message with tId = 0x");
    for (int i = 0; i < 12; ++i)
        printf("%02x", stun->transactionId[i]);
    printf("\n");

    for (int i = 0; i < 4; ++i) {
        if (stun->cookie[i] != magicCookie[i]) 
            return PARSE_INVALID_COOKIE;
    }

    if (stun->len + 20 != msg->len) return PARSE_SIZE_MISMATCH;
    if (stun->len % 4 != 0) return PARSE_UNALIGNED_MESSAGE_SIZE;

    size_t processed = 0;
    stun->attributeCount = 0;

    while (stun->len - processed >= 4) {
        if (stun->attributeCount >= MAX_ATTR_CNT) {
            printf("More than %d attributes found in request, ignoring\n", MAX_ATTR_CNT);
            return PARSE_TOO_MANY_ATTRIBUTES;
        }

        Attribute* att = &stun->attributes[stun->attributeCount];
        att->type = parseShort(&p);
        att->len = parseShort(&p);
        processed += 4;

        if (stun->len - processed < att->len) {
            printf("Attribute has length %d, but remaining request length (%zu) won't allow it\n", att->len, stun->len - processed);
            return PARSE_MALFORMED_ATTRIBUTE;
        }

        parseArray(&p, &att->value, att->len);
        processed += align4(att->len);
        stun->attributeCount++;
    }

    return PARSE_SUCCESS;
}

static u32 emitUnknownAttribute(Message* msg, AttributeType* attrs, size_t count)
{
    size_t contentLen = align4(count * 2);
    size_t attrLen = 2 + 2 + contentLen;
    if (msg->len + attrLen > MAXMSGSIZE)
        return 0;

    writeShort(msg, ATTR_UNKNOWN_ATTRIBUTE);
    writeShort(msg, count * 2);

    for (int i = 0; i < count; ++i)
        writeShort(msg, attrs[i]);

    if (count % 2)
        writeShort(msg, 0);

    return attrLen;
}

static u32 emitErrorAttribute(Message* msg, ErrorCodeAttrValue code, u8* errMsg, size_t errMsgLen)
{
    size_t contentLen = align4(errMsgLen);
    size_t attrLen = 4 + 4 + contentLen;
    if (msg->len + attrLen > MAXMSGSIZE)
        return 0;

    writeShort(msg, ATTR_ERROR_CODE);
    writeShort(msg, errMsgLen + 4);

    writeShort(msg, 0);
    writeByte(msg, code / 100);
    writeByte(msg, code % 100);

    writeArray(msg, errMsg, errMsgLen);
    for (int i = errMsgLen; i < contentLen; ++i)
        writeByte(msg, 0);

    return attrLen;
}

static u32 emitXorMappedAddress(Message* msg, Address* src, u8* transactionId)
{
    size_t addrLen = src->type == IPV4 ? 4 : 16;
    size_t attrLen = 2 + 2 + 2 + 2 + addrLen;
    if (msg->len + attrLen > MAXMSGSIZE)
        return 0;

    writeShort(msg, ATTR_XOR_MAPPED_ADDRESS);
    writeShort(msg, addrLen + 4);

    u8 addrFamily = src->type == IPV4 ? 0x01 : 0x02;
    writeShort(msg, addrFamily);

    writeByte(msg, getShortMsb(src->port) ^ magicCookie[0]);
    writeByte(msg, getShortLsb(src->port) ^ magicCookie[1]);

    for (int i = 0; i < 4; ++i)
        writeByte(msg, src->ip[i] ^ magicCookie[i]);

    if (src->type == IPV6) {
        for (int i = 0; i < 12; ++i)
            writeByte(msg, src->ip[4 + i] ^ transactionId[i]);
    }

    return attrLen;
}

static ProcessingResult processStunMessage(StunMessage* req, Address* source, Message* resp)
{
    MessageMethod reqMethod = ((req->type & 0x3E00) >> 2) | ((req->type & 0x00E0) >> 1) | (req->type & 0x000F);
    MessageClass reqClass = ((req->type & 0x0100) >> 7) | ((req->type & 0x0010) >> 4);

    if (reqMethod != METHOD_BINDING) return PROC_UNSUPPORTED_METHOD;
    if (reqClass != CLASS_REQUEST) return PROC_UNSUPPORTED_CLASS;

    MessageMethod respMethod = METHOD_BINDING;
    MessageClass respClass = CLASS_SUCCESS_RESPONSE;

    AttributeType validAttrs[] = {
        ATTR_USERNAME,
        ATTR_MESSAGE_INTEGRITY,
        ATTR_FINGERPRINT,
        ATTR_REALM,
        ATTR_NONCE,
        ATTR_SOFTWARE,
    };

    ErrorCodeAttrValue errorCode = 0;
    AttributeType unknownAttrs[MAX_ATTR_CNT];
    u8 unknownCount = 0;

    for (int i = 0; i < req->attributeCount; ++i) {
        u8 valid = 0;
        for (int j = 0; j < sizeof(validAttrs) / sizeof(AttributeType); ++j)
            valid |= req->attributes[i].type == validAttrs[j];

        if (valid || req->attributes[i].type >= COMPREHENSION_REQUIRED_CUTOFF)
            continue;

        printf("Unknown attribute %08X on index %08X for request ", req->attributes[i].type, i);
        for (int k = 0; k < 12; ++k)
            printf("%02X", req->transactionId[k]);
        printf(", count = %d\n", unknownCount);

        unknownAttrs[unknownCount++] = req->attributes[i].type;
        errorCode = ERROR_UNKNOWN_ATTRIBUTE;
        respClass = CLASS_ERROR_RESPONSE;
    }

    // Build response header
    u16 respType  = ((respMethod & 0x0F80) << 2) | ((respMethod & 0x0070) << 1) | (respMethod & 0x000F);
        respType |= ((respClass & 0x0002) << 7) | ((respClass & 0x0001) << 4);
    writeShort(resp, respType);

    u16 respSize = 0;
    u8* respSizeOffset = resp->data + resp->len;
    writeShort(resp, 0); // Reserve space for size

    writeArray(resp, magicCookie, COOKIE_SIZE);
    writeArray(resp, req->transactionId, TRANSACTION_SIZE);

    if (respClass == CLASS_SUCCESS_RESPONSE) {
        respSize += emitXorMappedAddress(resp, source, req->transactionId);
    }
    else {
        if (errorCode == ERROR_UNKNOWN_ATTRIBUTE) {
            char* err = "unknown attribute";
            respSize += emitUnknownAttribute(resp, unknownAttrs, unknownCount);
            respSize += emitErrorAttribute(resp, errorCode, err, strlen(err));
        }
    }

    *respSizeOffset++ = getShortMsb(respSize);
    *respSizeOffset++ = getShortLsb(respSize);

    return PROC_SUCCESS;
}

MessageResult processMessage(Message *in, Address *source, Message *out)
{
    /* Parse message */
    StunMessage req;
    ParseResult parse = parseStunMessage(in, &req);
    if (parse != PARSE_SUCCESS) {
        printf("Failed parsing message (error = %#08X)\n", parse);
        return MESSAGE_IGNORE;
    }

    printf("  attributeCount = %d\n", req.attributeCount);

    /* Process request */
    ProcessingResult proc = processStunMessage(&req, source, out);
    if (proc != PROC_SUCCESS) {
        printf("Failed processing message (error = %#08X)\n", proc);
        return MESSAGE_IGNORE;
    }

    return MESSAGE_RESPOND;
}
