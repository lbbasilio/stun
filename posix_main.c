#include "contract.h"
#include "stun.c"

#include <signal.h>
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define PORT 8080

void signalHandler(int signal)
{
    if (signal == SIGINT) {
        printf("SIGINT intercepted!\n");
        exit(0);
    }
}

int main()
{
    signal(SIGINT, signalHandler);

    int sock = socket(AF_INET6, SOCK_DGRAM, 0);
    if (sock < 0) {
        printf("Error at socket(): %#08X\n", errno);
        return 1;
    }

    // By default, ipv6 sockets also accept ipv4 connections
    struct sockaddr_in6 si = {
        .sin6_family = AF_INET6,
        .sin6_addr = in6addr_any,
        .sin6_port = htons(PORT),
    };

    if (bind(sock, (struct sockaddr*)&si, sizeof(si)) < 0) {
        printf("Error at bind(): %#08X\n", errno);
        return 1;
    }

    printf("Listening on 0.0.0.0:%d...\n", PORT);
    printf("Listening on [::]:%d...\n", PORT);

    Message in, out;
    struct sockaddr_in6 source;
    socklen_t sourceLen = sizeof(source);

    for (;;) {
        memset(&in, 0, sizeof(in));
        memset(&source, 0, sizeof(source));

        ssize_t received = recvfrom(sock, 
                                    in.data, 
                                    sizeof(in.data), 
                                    0, 
                                    (struct sockaddr*)&source,
                                    &sourceLen);
        if (received < 0) {
            printf("Error at recvfrom(): %#08X\n", errno);
            continue;
        }

        in.len = received;

        Address addr;
        memset(&addr, 0, sizeof(Address));

        addr.port = ntohs(source.sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&source.sin6_addr)) {
            addr.type = IPV4;
            memcpy(addr.ipv4, &source.sin6_addr.s6_addr[12], 4);
        } else {
            addr.type = IPV6;
            memcpy(addr.ipv6, &source.sin6_addr.s6_addr, 16);
        }

        if (processMessage(&in, &addr, &out) == MESSAGE_IGNORE) {
            printf("Ignoring message...\n");
            continue;
        }

        ssize_t sent = sendto(sock, 
                              out.data, 
                              out.len, 
                              0, 
                              (struct sockaddr*)&source, 
                              sourceLen);
        if (sent < 0) {
            printf("Error at sendto(): %#08X\n", errno);
            continue;
        }
    }

    return 0;
}
