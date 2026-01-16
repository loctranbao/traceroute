import struct
import socket


class IP_Header:
    def __init__(self):
        pass

    def __str__(self):
        return f""" IP_Header
        protocol:{self.protocol}
        ttl:{self.ttl}
        src_ip:{self.src_ip}
        dest_ip:{self.dest_ip}
        checksum:{self.checksum}
        """
    def set_version(self, version):
        self.version = version
        return self

    def set_header_len(self, header_len):
        self.header_len = header_len
        return self

    def set_tos(self, tos):
        self.tos = tos
        return self

    def set_total_len(self, total_len):
        self.total_len = total_len
        return self

    def set_id(self, id):
        self.id = id
        return self

    def set_frag_off(self, frag_off):
        self.frag_off = frag_off
        return self

    def set_checksum(self, checksum):
        self.checksum = checksum
        return self

    def set_protocol(self, protocol):
        self.protocol = protocol
        return self

    def set_ttl(self, ttl):
        self.ttl = ttl
        return self

    def set_src_ip(self, src_ip):
        self.src_ip = src_ip
        return self

    def set_dest_ip(self, dest_ip):
        self.dest_ip = dest_ip
        return self

    def set_checksum(self, checksum):
        self.checksum = checksum
        return self

class IP:
    def parse(header):
        iph = struct.unpack('!QBBH4s4s', header)
        ip_header = IP_Header() \
            .set_ttl(iph[1]) \
            .set_protocol(iph[2]) \
            .set_checksum(iph[3]) \
            .set_src_ip(socket.inet_ntoa(iph[4])) \
            .set_dest_ip(socket.inet_ntoa(iph[5]))
        return ip_header

    def build(ip_header):
        ip_ihl_ver = (ip_header.version << 4) + ip_header.header_len
        # Format: B(1), B(1), H(2), H(2), H(2), B(1), B(1), H(2), 4s(4), 4s(4)
        raw_ip_header = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, ip_header.tos, ip_header.total_len, 
                                ip_header.id, ip_header.frag_off, ip_header.ttl, ip_header.protocol,
                                ip_header.checksum, 
                                ip_header.src_ip, ip_header.dest_ip)
        return raw_ip_header

    def get_non_loopback_ip():
        """
        Get the non-loopback IP address of the local machine.
        """
        try:
            # Create a temporary socket to an external address (Google's DNS)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip_address = s.getsockname()[0]
            s.close()
            return ip_address
        except socket.error:
            # Fallback if no external connection is available (e.g., disconnected from network)
            # This approach might still return the loopback address in some setups.
            hostname = socket.gethostname()
            ip_addresses = socket.gethostbyname_ex(hostname)[2]
            for ip in ip_addresses:
                if not ip.startswith("127."):
                    return ip
            return "127.0.0.1" # Default to loopback if all else fails       