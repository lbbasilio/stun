#include <windows.h>
#include <stdio.h>

#define PORT 8489
#define MAXMSGSIZE 0x10000

char buffer[MAXMSGSIZE];

void printBuffer(int len)
{
    for (int i = 0; i < len; ++i) {
        printf("%02X %c\n", buffer[i], buffer[i]);
    }
}

int main()
{
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);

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

    memset(buffer, 0, sizeof(buffer));
    size_t msgLen = 0;
    if ((msgLen = recvfrom(sock, buffer, sizeof(buffer), 0, NULL, 0)) == SOCKET_ERROR) {
        printf("Error at recvfrom(): %lx\n", WSAGetLastError());
        goto end;
    } else {
        printBuffer(msgLen);
    }


end:
    WSACleanup();
    return 0;
}
