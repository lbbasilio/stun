#include "contract.h"
#include "stun.c"

#include <windows.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>

#define PORT 13131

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
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    signal(SIGINT, signalHandler);

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) {
        printf("Error at socket(): %#08X\n", WSAGetLastError());
        goto INIT_FAILURE;
    }

    SOCKADDR_IN si = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(PORT),
    };

    if (bind(sock, (struct sockaddr*)&si, sizeof(si)) == SOCKET_ERROR) {
        printf("Error at bind(): %#08X\n", WSAGetLastError());
        goto INIT_FAILURE;
    }

    printf("Listening on 0.0.0.0:%d...\n", PORT);

    Message in, out;
    SOCKADDR_IN source;
    int sourceLen = sizeof(source);

    for (;;) {
        memset(&in, 0, sizeof(in));
        memset(&out, 0, sizeof(out));
        memset(&source, 0, sizeof(source));

        int received = recvfrom(sock,
                                in.data,
                                sizeof(in.data),
                                0,
                                (SOCKADDR*)&source,
                                &sourceLen);
        if (received == SOCKET_ERROR) {
            printf("Error at recvfrom(): %$08X\n", WSAGetLastError());
            continue;
        }

        in.len = received;

        Address addr;
        memset(&addr, 0, sizeof(Address));

        addr.port = ntohs(source.sin_port);
        addr.type = IPV4;
        memcpy(addr.ip, &source.sin_addr.s_addr, 4);

        if (processMessage(&in, &addr, &out) == MESSAGE_IGNORE) {
            printf("Ignoring message...\n");
            continue;
        }

        int sent = sendto(sock,
                          out.data,
                          out.len,
                          0,
                          (SOCKADDR*)&source,
                          sourceLen);
        if (sent == SOCKET_ERROR) {
            printf("Error at sendto(): %lx\n", WSAGetLastError());
            continue;
        }
    }

    WSACleanup();
    return 0;

INIT_FAILURE:
    WSACleanup();
    return 1;
}
