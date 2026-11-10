#include "contract.h"

#include <stdio.h>
#include <string.h>

#define MAXATTRSIZE 0x20
#define MAXATTRCNT 0x10

static u8 magicCookie[4] = { 0x21, 0x12, 0xA4, 0x42 };

typedef enum : u8
{
    PARSE_SUCCESS = 0,
    PARSE_SIZE_MISMATCH,
    PARSE_UNALIGNED_MESSAGE_SIZE,
    PARSE_MALFORMED_HEADER,
    PARSE_MALFORMED_ATTRIBUTE,
    PARSE_INVALID_COOKIE,
} ParseResult;

typedef enum : u8
{
    PROC_SUCCESS = 0,
    PROC_UNSUPPORTED_CLASS,
    PROC_UNSUPPORTED_METHOD,
} ProcessingResult;

typedef struct {
    size_t len;
    u8* rawBuffer;
    u8* head;
} Parser;

static i16 parseShort(Parser* p) { return ((u16)*p->head++ << 8) | ((u16)*p->head++); }
static i32 parseWord(Parser* p) { return (*p->head++ << 24) | (*p->head++ << 16) | (*p->head++ << 8) | (*p->head++); }
static void parseArray(Parser* p, u8* arr, size_t len) 
{
    memcpy(arr, p->head, len);
    p->head += len;
}

#define COMPREHENSION_REQUIRED_CUTOFF 0x8000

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
    u8 value[MAXATTRSIZE];
} Attribute;

typedef struct {
    // Header
    u16 preamble; // 0x00
    u16 type;
    u16 len;
    u8 cookie[4]; // 0x2112A442
    u8 transactionId[12];

    // Derived fields
    MessageMethod method;
    MessageClass class;

    // Attributes
    Attribute attributes[MAXATTRCNT];
    u8 attributeCount;

} StunMessage;

static ParseResult parseStunMessage(Message* msg, StunMessage* stun)
{
    if (msg->len < 20) return PARSE_MALFORMED_HEADER;

    Parser p; 
    p.len = msg->len;
    p.rawBuffer = msg->data;
    p.head = msg->data;

    stun->preamble = *p.head & 0xC0;
    stun->type = parseShort(&p);
    stun->len = parseShort(&p);

    parseArray(&p, stun->cookie, sizeof(stun->cookie));
    parseArray(&p, stun->transactionId, sizeof(stun->transactionId));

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
        if (stun->attributeCount >= MAXATTRCNT) {
            printf("More than %d attributes found in request, ignoring\n", MAXATTRCNT);
            break;
        }

        Attribute* att = &stun->attributes[stun->attributeCount];
        att->type = parseShort(&p);
        att->len = parseShort(&p);
        processed += 4;

        if (stun->len - processed < att->len) {
            printf("Attribute has length %d, but remaining request length (%zu) won't allow it\n", att->len, stun->len - processed);
            return PARSE_MALFORMED_ATTRIBUTE;
        } else if (att->len > MAXATTRSIZE) {
            printf("Attribute is too large (%d)\n", att->len);
            return PARSE_MALFORMED_ATTRIBUTE;
        }

        parseArray(&p, att->value, att->len);
        processed += att->len;
        stun->attributeCount++;
    }

    return PARSE_SUCCESS;
}

static ProcessingResult processStunMessage(StunMessage* req, Address* source, StunMessage* resp)
{
    MessageMethod reqMethod = ((req->type & 0x3D00) >> 2) | ((req->type & 0x00E0) >> 1) | (req->type & 0x000F);
    MessageClass reqClass = ((req->type & 0x0100) >> 7) | ((req->type & 0x0010) >> 4);

    if (reqMethod != METHOD_BINDING) return PROC_UNSUPPORTED_METHOD;
    if (reqClass != CLASS_REQUEST) return PROC_UNSUPPORTED_CLASS;

    MessageMethod respMethod = METHOD_BINDING;
    MessageClass respClass = CLASS_SUCCESS_RESPONSE;

    // Process attributes
    resp->attributeCount = 0;
    resp->len = 0;

    AttributeType validAttrs[] = {
        ATTR_USERNAME,
        ATTR_MESSAGE_INTEGRITY,
        ATTR_FINGERPRINT,
        ATTR_REALM,
        ATTR_NONCE,
        ATTR_SOFTWARE,
    };

    ErrorCodeAttrValue errorCode = 0;
    AttributeType unknownAttrs[MAXATTRCNT];
    u8 unknownCount = 0;

    for (int i = 0; i < req->attributeCount; ++i) {
        u8 valid = 0;
        for (int j = 0; j < sizeof(validAttrs) / sizeof(AttributeType); ++j)
            valid |= req->attributes[i].type == validAttrs[j];

        if (valid || req->attributes[i].type > COMPREHENSION_REQUIRED_CUTOFF) 
            continue;

        printf("Unknown attribute %08X on index %08X for request ", req->attributes[i].type, i);
        for (int k = 0; k < 12; ++k)
            printf("%02X", req->transactionId[k]);
        printf(", count = %d\n", unknownCount);

        unknownAttrs[unknownCount++] = req->attributes[i].type;
        errorCode = ERROR_UNKNOWN_ATTRIBUTE;
    }

    if (unknownCount > 0) {
        Attribute* unk= &resp->attributes[resp->attributeCount++];
        unk->type = ATTR_UNKNOWN_ATTRIBUTE;

        u16 head = 0;
        for (int i = 0; i < unknownCount; ++i) {
            unk->value[head++] = (unknownAttrs[i] & 0xFF00) >> 8;
            unk->value[head++] = unknownAttrs[i] & 0x00FF;
        }

        if (unknownCount % 2) {
            // Add padding
            unk->value[head++] = 0;
            unk->value[head++] = 0;
        }

        unk->len = head;
        resp->len += head + 4;
    }

    if (errorCode > 0) {
        char msg[32] = "unknown attribute";

        Attribute* err = &resp->attributes[resp->attributeCount++];
        err->type = ATTR_ERROR_CODE;

        u16 head = 0;
        err->value[head++] = 0;
        err->value[head++] = 0;
        err->value[head++] = errorCode / 100;
        err->value[head++] = errorCode % 100;
        memcpy(err->value + head, msg, sizeof(msg));
        head += sizeof(msg);

        err->len = head;
        resp->len += head + 4;

        // Change response class to error response
        respClass = CLASS_ERROR_RESPONSE;
    }

    // Build response header
    resp->type = ((respMethod & 0x0F40) << 2) | ((respMethod & 0x0070) < 1) | (respMethod & 0x000F);
    resp->type |= ((respClass & 0x0002) << 7) | ((respClass & 0x0001) << 4);

    memcpy(resp->cookie, magicCookie, sizeof(resp->cookie));
    memcpy(resp->transactionId, req->transactionId, sizeof(resp->transactionId));

    if (respClass == CLASS_SUCCESS_RESPONSE) {
        Attribute* addr = &resp->attributes[resp->attributeCount++];
        Attribute* xorAddr = &resp->attributes[resp->attributeCount++];

        size_t addrLen = source->type == IPV4 ? 4 : 16;
        u8 addrFamily = source->type == IPV4 ? 0x01 : 0x02;

        addr->type = ATTR_MAPPED_ADDRESS;
        xorAddr->type = ATTR_XOR_MAPPED_ADDRESS;

        // Family + port + address length
        addr->len = 2 + 2 + addrLen;
        xorAddr->len = 2 + 2 + addrLen;

        // Header + attribute length
        resp->len += 4 + addr->len;
        resp->len += 4 + xorAddr->len;

        // Family
        addr->value[0] = 0x00;
        addr->value[1] = addrFamily;
        xorAddr->value[0] = 0x00;
        xorAddr->value[1] = addrFamily;

        // X-Port
        addr->value[2] = (source->port & 0xFF00) >> 8;
        addr->value[3] = source->port & 0x00FF;
        xorAddr->value[2] = ((source->port & 0xFF00) >> 8) ^ magicCookie[0];
        xorAddr->value[3] = (source->port & 0x00FF) ^ magicCookie[1];

        // X-Address
        for (int i = 0; i < addrLen; ++i) {
            addr->value[4 + i] = source->ipv4[i];
            xorAddr->value[4 + i] = (source->ipv4[i]) ^ magicCookie[i];
        }
    }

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
    StunMessage resp;
    ProcessingResult proc = processStunMessage(&req, source, &resp);
    if (proc != PROC_SUCCESS) {
        printf("Failed processing message (error = %#08X)\n", proc);
        return MESSAGE_IGNORE;
    }

    /* Stamp response into message */
    memset(out, 0, sizeof(*out));

    out->data[out->len++] = (resp.type & 0xFF00) >> 8;
    out->data[out->len++] = resp.type & 0x00FF;

    out->data[out->len++] = (resp.len & 0xFF00) >> 8;
    out->data[out->len++] = resp.len & 0x00FF;

    // Magic Cookie
    for (int i = 0; i < 4; ++i)
        out->data[out->len++] = resp.cookie[i];

    // Transaction ID
    for (int i = 0; i < 12; ++i)
        out->data[out->len++] = resp.transactionId[i];

    // Attributes
    for (int i = 0; i < resp.attributeCount; ++i) {
        out->data[out->len++] = (resp.attributes[i].type & 0xFF00) >> 8;
        out->data[out->len++] = resp.attributes[i].type & 0x00FF;
        out->data[out->len++] = (resp.attributes[i].len & 0xFF00) >> 8;
        out->data[out->len++] = resp.attributes[i].len & 0x00FF;
        memcpy(out->data + out->len, resp.attributes[i].value, resp.attributes[i].len);
        out->len += resp.attributes[i].len;
    }

    return MESSAGE_RESPOND;
}
