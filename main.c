#include <windows.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>

#define PORT 13131
#define MAXMSGSIZE 0x10000
#define MAXATTRSIZE 0x20
#define MAXATTRCNT 0x08

uint8_t buffer[MAXMSGSIZE];
uint8_t magicCookie[4] = { 0x21, 0x12, 0xA4, 0x42 };

typedef struct {
    size_t len;
    uint8_t* rawBuffer;
    uint8_t* head;
} Parser;

int16_t parseShort(Parser* p) { return ((uint16_t)*p->head++ << 8) | ((uint16_t)*p->head++); }
int32_t parseWord(Parser* p) { return (*p->head++ << 24) | (*p->head++ << 16) | (*p->head++ << 8) | (*p->head++); }
void parseArray(Parser* p, uint8_t* arr, size_t len) 
{
    memcpy(arr, p->head, len);
    p->head += len;
}

typedef struct {
    uint16_t type;
    uint16_t len;
    uint8_t value[MAXATTRSIZE];
} Attribute;

typedef struct {
    // Header
    uint16_t preamble; // 0x00
    uint16_t type;
    uint16_t len;
    uint8_t cookie[4]; // 0x2112A442
    uint8_t transactionId[12];

    // Derived fields
    uint16_t method;
    uint16_t class;

    // Attributes
    Attribute attributes[MAXATTRCNT];
    uint8_t attributeCount;

} StunPayload;

#define SIZE_MISMATCH               0x1
#define UNALIGNED_MESSAGE_SIZE      0x2
#define MALFORMED_HEADER            0x3
#define MALFORMED_ATTRIBUTE         0x4
#define INVALID_COOKIE              0x5

#define ATTR_MAPPED_ADDRESS     0x0001
#define ATTR_USERNAME           0x0006
#define ATTR_MESSAGE_INTEGRITY  0x0008
#define ATTR_ERROR_CODE         0x0009
#define ATTR_UNKNOWN_ATTRIBUTE  0x000A
#define ATTR_REALM              0x0014
#define ATTR_NONCE              0x0015
#define ATTR_XOR_MAPPED_ADDRESS 0x0020

#define ATTR_SOFTWARE           0x8022
#define ATTR_ALTERNATE_SERVER   0x8023
#define ATTR_FINGERPRINT        0x8028

int32_t parseRequestPayload(uint8_t* buffer, size_t len, StunPayload* req)
{
    if (len < 20) return MALFORMED_HEADER;

    Parser p; 
    p.len = len;
    p.rawBuffer = buffer;
    p.head = buffer;

    req->preamble = *p.head & 0xC0;
    req->type = parseShort(&p);
    req->len = parseShort(&p);

    parseArray(&p, req->cookie, sizeof(req->cookie));
    parseArray(&p, req->transactionId, sizeof(req->transactionId));

    for (int i = 0; i < 4; ++i) {
        if (req->cookie[i] != magicCookie[i]) 
            return INVALID_COOKIE;
    }

    if (req->len + 20 != len) return SIZE_MISMATCH;
    if (req->len % 4 != 0) return UNALIGNED_MESSAGE_SIZE;

    size_t processed = 0;
    while (req->len - processed >= 4) {
        if (req->attributeCount >= MAXATTRCNT) {
            printf("More than %d attributes found in request, ignoring\n", MAXATTRCNT);
            break;
        }

        Attribute* att = &req->attributes[req->attributeCount];
        att->type = parseShort(&p);
        att->len = parseShort(&p);
        processed += 4;

        if (req->len - processed < att->len) {
            printf("Attribute has length %d, but remaining request length (%d) won't allow it\n", req->len - processed);
            return MALFORMED_ATTRIBUTE;
        }
        req->attributeCount++;
    }

    return 0;
}

int32_t processRequestAttributes(SOCKADDR_IN* source, StunPayload* req, StunPayload* resp)
{
    uint16_t validAttr[] = {
        ATTR_USERNAME,
        ATTR_MESSAGE_INTEGRITY,
        ATTR_FINGERPRINT,
        ATTR_REALM,
        ATTR_NONCE,
        ATTR_SOFTWARE,
    };

    for (int i = 0; i < req->attributeCount; ++i) {
        uint8_t found = FALSE;
        for (int j = 0; j < sizeof(validAttr) / sizeof(uint16_t); ++j)
            found |= req->attributes[i].type == validAttr[j];

        if (!found) {
            printf("Unknown attribute: %04X\n", req->attributes[i].type);
        }
    }

    Attribute* addr = &resp->attributes[resp->attributeCount++];
    Attribute* xorAddr = &resp->attributes[resp->attributeCount++];

    addr->type = ATTR_MAPPED_ADDRESS;
    addr->len = 0x08;
    xorAddr->type = ATTR_XOR_MAPPED_ADDRESS;
    xorAddr->len = 0x08;

    // Family (ipv4)
    addr->value[0] = 0x00;
    addr->value[1] = 0x01;
    xorAddr->value[0] = 0x00;
    xorAddr->value[1] = 0x01;

    // X-Port
    addr->value[2] = (source->sin_port & 0xFF00) >> 8;
    addr->value[3] = source->sin_port & 0x00FF;
    xorAddr->value[2] = ((source->sin_port & 0xFF00) >> 8) ^ magicCookie[0];
    xorAddr->value[3] = (source->sin_port & 0x00FF) ^ magicCookie[1];

    // X-Address
    addr->value[4] = source->sin_addr.S_un.S_un_b.s_b1;
    addr->value[5] = source->sin_addr.S_un.S_un_b.s_b2;
    addr->value[6] = source->sin_addr.S_un.S_un_b.s_b3;
    addr->value[7] = source->sin_addr.S_un.S_un_b.s_b4;
    xorAddr->value[4] = (source->sin_addr.S_un.S_un_b.s_b1) ^ magicCookie[0];
    xorAddr->value[5] = (source->sin_addr.S_un.S_un_b.s_b2) ^ magicCookie[1];
    xorAddr->value[6] = (source->sin_addr.S_un.S_un_b.s_b3) ^ magicCookie[2];
    xorAddr->value[7] = (source->sin_addr.S_un.S_un_b.s_b4) ^ magicCookie[3];

    return 0;
}

void processRequest(SOCKET sock, SOCKADDR_IN* source, uint8_t* buffer, size_t len)
{
    /* Parse request */
    StunPayload req;
    int32_t status = parseRequestPayload(buffer, len, &req);
    if (status) {
        printf("Failed parsing message (error = 0x%08X)\n", status);
        return;
    }

    /* Process request */
    uint16_t method = ((req.type & 0x3D00) >> 2) | ((req.type & 0x00E0) >> 1) | (req.type & 0x000F);
    uint16_t class = ((req.type & 0x0100) >> 7) | ((req.type & 0x0010) >> 4);

    uint16_t respMethod = method;
    uint16_t respClass = 0b10;

    /* Build response */
    StunPayload respp;
    respp.type = ((respMethod & 0x0F40) << 2) | ((respMethod & 0x0070) < 1) | (respMethod & 0x000F);
    respp.type |= ((respClass & 0x0002) << 7) | ((respClass & 0x0001) << 4);
    respp.len = 12;

    memcpy(respp.cookie, magicCookie, sizeof(respp.cookie));
    memcpy(respp.transactionId, req.transactionId, sizeof(respp.transactionId));

    respp.attributeCount = 0;
    processRequestAttributes(source, &req, &respp);

    /* Stamp response into buffer */
    uint16_t respLen = 0;
    uint8_t resp[MAXMSGSIZE];
    memset(resp, 0, sizeof(resp));

    resp[respLen++] = (respp.type & 0xFF00) >> 8;
    resp[respLen++] = respp.type & 0x00FF;

    // Message Length
    uint16_t bodySize = 0;
    for (int i = 0; i < respp.attributeCount; ++i)
        bodySize += respp.attributes[i].len + 4;

    resp[respLen++] = (bodySize & 0xFF00) >> 8;
    resp[respLen++] = bodySize & 0x00FF;

    // Magic Cookie
    for (int i = 0; i < 4; ++i)
        resp[respLen++] = respp.cookie[i];

    // Transaction ID
    for (int i = 0; i < 12; ++i)
        resp[respLen++] = respp.transactionId[i];

    // Attributes
    for (int i = 0; i < respp.attributeCount; ++i) {
        resp[respLen++] = (respp.attributes[i].type & 0xFF00) >> 8;
        resp[respLen++] = respp.attributes[i].type & 0x00FF;
        resp[respLen++] = (respp.attributes[i].len & 0xFF00) >> 8;
        resp[respLen++] = respp.attributes[i].len & 0x00FF;
        memcpy(resp + respLen, respp.attributes[i].value, respp.attributes[i].len);
        respLen += respp.attributes[i].len;
    }

    int sent = sendto(sock, (char*)&resp, respLen, 0, (SOCKADDR*)source, sizeof(*source));
    if (sent == SOCKET_ERROR) {
        printf("Error at sendto(): %lx\n", WSAGetLastError());
    } else if (sent < respLen) {
        printf("sendto() sent only %d bytes (%d expected)\n", sent, respLen);
    }
}

void printBuffer(uint8_t* buffer, int len)
{
    for (int i = 0; i < len; ++i) {
        printf("%02X %d %c\n", buffer[i], buffer[i], buffer[i]);
    }
}

void signalHandler(int signal)
{
    if (signal == SIGINT) {
        printf("SIGINT intercepted!\n");
        WSACleanup();
        exit(0);
    }
}

int main()
{
    printf("%d vs %d\n", sizeof(char), sizeof(int8_t));
    signal(SIGINT, signalHandler);

    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        printf("Error at socket(): %lx\n", WSAGetLastError());
        goto end;
    }

    struct sockaddr_in si = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(PORT),
    };

    if (bind(sock, (struct sockaddr*)&si, sizeof(si)) == SOCKET_ERROR) {
        printf("Error at bind(): %lx\n", WSAGetLastError());
        goto end;
    }

    SOCKADDR_IN sourceAddress;
    int sourceAddressLen = sizeof(sourceAddress);
    for (;;) {
        size_t len = 0;
        memset(buffer, 0, sizeof(buffer));
        memset(&sourceAddress, 0, sizeof(sourceAddress));
        if ((len = recvfrom(sock,
                            buffer,
                            sizeof(buffer),
                            0,
                            (SOCKADDR*)&sourceAddress,
                            &sourceAddressLen)) == SOCKET_ERROR) {
            printf("Error at recvfrom(): %lx\n", WSAGetLastError());
            goto end;
        } else {
            //printBuffer(buffer, len);
            processRequest(sock, &sourceAddress, buffer, len);
        }
    }

end:
    WSACleanup();
    return 0;
}
