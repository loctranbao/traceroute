import struct
import socket
import array

class ICMP_Header:
    def __init__(self):
        pass

    def __str__(self):
        return f"""ICMP_Header
        type:{self.type}
        code:{self.code}
        """

    def set_type(self, _type):
        self.type = _type
        return self

    def set_code(self, code):
        self.code = code
        return self

    def set_checksum(self, checksum):
        self.checksum = checksum
        return self

    def set_id(self, id):
        self.id = id
        return self

    def set_sequence(self, sequence):
        self.sequence = sequence
        return self


class ICMP:
    def parse(header):
        icmph = struct.unpack('!BBHHH', header)
        icmp_header = ICMP_Header() \
            .set_type(icmph[0]) \
            .set_code(icmph[1])
        return icmp_header

    def build(icmp_header, payload):
        header = struct.pack('!BBHHH', icmp_header.type,
            icmp_header.code, icmp_header.checksum,
            icmp_header.id, icmp_header.sequence)

        icmp_header.set_checksum(ICMP.calculate_checksum(header + payload))

        raw_icmp_header = struct.pack('!BBHHH', icmp_header.type,
            icmp_header.code, icmp_header.checksum,
            icmp_header.id, icmp_header.sequence)
        return raw_icmp_header

    def calculate_checksum(packet):
        if len(packet) % 2 != 0:
            packet += b'\x00'
        res = array.array("H", packet)
        s = sum(res)
        s = (s >> 16) + (s & 0xffff)
        s += s >> 16
        return socket.htons(~s & 0xffff)
