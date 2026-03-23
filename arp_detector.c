#include <stdio.h>
#include <pcap.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/if_ether.h>
#include <net/ethernet.h>
#include <unistd.h>

#define ARP_REQUEST 1
#define ARP_RESPONSE 2
#define MAX_ENTRIES 200

// ARP HEADER STRUCT
typedef struct _arp_hdr
{
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t opcode;
    uint8_t sender_mac[6];
    uint8_t sender_ip[4];
    uint8_t target_mac[6];
    uint8_t target_ip[4];
} arp_hdr;

// IP-MAC TABLE
struct ip_mac_table
{
    char ip[16];
    char mac[18];
};

struct ip_mac_table table[MAX_ENTRIES];
int table_size = 0;

// Convert MAC to string
char *get_mac(uint8_t mac[6])
{
    char *m = malloc(20);
    sprintf(m, "%02X:%02X:%02X:%02X:%02X:%02X",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return m;
}

// Convert IP to string
char *get_ip(uint8_t ip[4])
{
    char *m = malloc(20);
    sprintf(m, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
    return m;
}

// LOG ALERT
void log_alert(char *ip, char *mac)
{
    FILE *f = fopen("arp_alert.log", "a");
    fprintf(f, "[!] ARP SPOOF DETECTED: IP=%s MAC=%s\n", ip, mac);
    fclose(f);
}

// CHECK SPOOF LOGIC
int check_spoof(char *ip, char *mac)
{
    for (int i = 0; i < table_size; i++)
    {
        if (strcmp(table[i].ip, ip) == 0)
        {
            if (strcmp(table[i].mac, mac) != 0)
                return 1; // SPOOF FOUND
        }
    }

    // STORE NEW ENTRY
    if (table_size < MAX_ENTRIES)
    {
        strcpy(table[table_size].ip, ip);
        strcpy(table[table_size].mac, mac);
        table_size++;
    }
    return 0;
}

// PRINT INTERFACES
void list_interfaces()
{
    pcap_if_t *alldevs, *d;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0;

    if (pcap_findalldevs(&alldevs, errbuf) == -1)
    {
        printf("Error: %s\n", errbuf);
        return;
    }

    printf("\nAvailable Interfaces:\n");
    for (d = alldevs; d; d = d->next)
        printf("[%d] %s\n", ++i, d->name);
}

// VERSION BANNER
void print_version()
{
    printf("\033[1;32m");

    printf("    __    ___    __  ____________          \n");
    printf("   / /   /   |  / / / /_  __/ __ \\         \n");
    printf("  / /   / /| | / /_/ / / / / /_/ /         \n");
    printf(" / /___/ ___ |/ __  / / / / ____/          \n");
    printf("/_____/_/  |_/_/ /_/_/_/ /_/               \n");
    printf("   /   |  / __ \\/ __ \\                     \n");
    printf("  / /| | / /_/ / /_/ /                     \n");
    printf(" / ___ |/ _, _/ ____/                      \n");
    printf("/_/ _|_/_/ |_/_/_            __            \n");
    printf("   / __ \\___  / /____  _____/ /_____  _____\n");
    printf("  / / / / _ \\/ __/ _ \\/ ___/ __/ __ \\/ ___/\n");
    printf(" / /_/ /  __/ /_/  __/ /__/ /_/ /_/ / /    \n");
    printf("/_____/\\___/\\__/\\___/\\___/\\__/\\____/_/     \n");
    printf("\nLAHTP ARP Detector v1.0\n");
    printf("Sniffing ARP packets & detecting spoofing attacks...\n\n");
}

// HELP MENU
void print_help(char *bin)
{
    printf("\nAvailable arguments:\n");
    printf("-------------------------\n");
    printf("-h or --help:\t\tPrint this help text.\n");
    printf("-l or --lookup:\t\tPrint available interfaces.\n");
    printf("-i or --interface:\tProvide interface to sniff.\n");
    printf("-v or --version:\tPrint version banner.\n");
    printf("-------------------------\n");

    printf("\nUsage: %s -i <interface>\n", bin);
    printf("Example: %s -i eth0\n", bin);
    printf("List interfaces: %s -l\n\n", bin);
}

// SNIFFER
void sniff(char *dev)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct pcap_pkthdr header;
    const u_char *packet;

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (!handle)
    {
        printf("Error: %s\n", errbuf);
        return;
    }

    printf("[+] Listening on %s ...\n\n", dev);

    while (1)
    {
        packet = pcap_next(handle, &header);
        if (!packet)
            continue;

        struct ether_header *eth = (struct ether_header *)packet;

        if (ntohs(eth->ether_type) == ETHERTYPE_ARP)
        {
            arp_hdr *arp = (arp_hdr *)(packet + 14);

            char *s_ip = get_ip(arp->sender_ip);
            char *s_mac = get_mac(arp->sender_mac);

            printf("ARP: IP=%s  MAC=%s\n", s_ip, s_mac);

            if (check_spoof(s_ip, s_mac))
            {
                printf("\033[1;31m[!!!] ARP SPOOF DETECTED !!!\033[0m\n");
                log_alert(s_ip, s_mac);
            }
        }
    }
}

// MAIN
int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        print_version();
        print_help(argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)
    {
        print_version();
        print_help(argv[0]);
    }
    else if (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--version") == 0)
    {
        print_version();
    }
    else if (strcmp(argv[1], "-l") == 0 || strcmp(argv[1], "--lookup") == 0)
    {
        list_interfaces();
    }
    else if (strcmp(argv[1], "-i") == 0 || strcmp(argv[1], "--interface") == 0)
    {
        if (argc < 3)
        {
            printf("Provide interface name!\n");
            list_interfaces();
            return 0;
        }
        sniff(argv[2]);
    }
    else
    {
        printf("Invalid option!\n");
        print_help(argv[0]);
    }

    return 0;
}
