import socket
import time
import sys
import os
import random

from IP import IP, IP_Header
from ICMP import ICMP, ICMP_Header


MAX_HOP=30

IP_HEADER_LENGTH = 20
ICMP_HEADER_LENGTH = 8
HOST_ADDR = IP.get_non_loopback_ip()

def send_ICMP_Echo(ttl, dest_ip):
    raw_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    hostaddr = socket.gethostbyname_ex(socket.gethostname())[2]
    ip_header = IP.build( \
        IP_Header() \
            .set_version(4) \
            .set_header_len(5) \
            .set_tos(0) \
            .set_total_len(0) \
            .set_id(random.getrandbits(16)) \
            .set_frag_off(0) \
            .set_ttl(ttl) \
            .set_protocol(socket.IPPROTO_ICMP) \
            .set_checksum(0) \
            .set_src_ip(socket.inet_aton(HOST_ADDR)) \
            .set_dest_ip(socket.inet_aton(dest_ip)) \
    )
    payload = b'TraceRoute@chenlog'
    icmp_header = ICMP.build( \
        ICMP_Header() \
            .set_type(8) \
            .set_code(0) \
            .set_checksum(0) \
            .set_id(random.getrandbits(16)) \
            .set_sequence(0) \
        , payload \
    )
    packet = ip_header + icmp_header + payload
    raw_socket.sendto(packet, (dest_ip, 0))
    raw_socket.close()

def recv_ICMP_Reply(ttl):
    icmp_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    icmp_socket.settimeout(1)
    dest_reached = False

    try:
        packet = icmp_socket.recv(65535)
        ip_header = IP.parse(packet[0:IP_HEADER_LENGTH])
        packet = packet[IP_HEADER_LENGTH:]

        icmp_header = ICMP.parse(packet[:ICMP_HEADER_LENGTH])
        packet = packet[ICMP_HEADER_LENGTH:]

        if ip_header.dest_ip == HOST_ADDR:
            if icmp_header.type == 0x0B:
                inner_ip_header = IP.parse(packet[0:IP_HEADER_LENGTH])
                hop_ip = ip_header.src_ip
                print(f"{ttl}: {ip_header.src_ip}")

            if icmp_header.type == 0x00 and icmp_header.code == 0x00:
                print(f"{ttl}: {ip_header.src_ip}")
                dest_reached = True
    except socket.timeout:
            print(f"{ttl}: * * *")
    finally:
        icmp_socket.close()
        return dest_reached

def get_route_by_distance(dest_ip):
    print(f"get_route_by_distance with destination={dest_ip}")
    for ttl in range(MAX_HOP):
        send_ICMP_Echo(ttl+1, dest_ip)
        if(recv_ICMP_Reply(ttl+1)):
            break
        time.sleep(0.5)

if __name__ == "__main__":
    hostname = sys.argv[1]
    try:
        ip_address = socket.gethostbyname(hostname)
        get_route_by_distance(ip_address)

    except socket.gaierror as e:
        print(f"Error resolving hostname {hostname}: {e}")    
