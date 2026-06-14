import collections
import os
import re
import sys
import zlib
from scapy.all import TCP, rdpcap

OUTDIR = input("[*] Please Enter the output path : ")
PCAP_FILE = input("[*] Please Enter the path for .pcap file : ")

Response = collections.namedtuple('Response', ['header', 'payload'])

def get_header(payload):
    try:
        header_raw = payload[:payload.index(b'\r\n\r\n')]
    except ValueError:
        return None
    
    header = dict(re.findall(r'(?P<name>.*?): (?P<value>.*?)\r\n', header_raw.decode('utf-8')))
    if 'Content-Type' not in header:
        return None
    return header

def extract_content(response, content_name='image'):
    content = None
    content_type = None
    
    if content_name in response.header['Content-Type']:
        content_type = response.header['Content-Type'].split('/')[1]
        content = response.payload[response.payload.index(b'\r\n\r\n')+4:]
        
        if 'Content-Encoding' in response.header:
            if response.header['Content-Encoding'] == 'gzip':
                content = zlib.decompress(content, zlib.MAX_WBITS | 16)
            elif response.header['Content-Encoding'] == 'deflate':
                content = zlib.decompress(content)
                
    return content, content_type

class Recapper:
    def __init__(self, fname):
        self.fname = fname
        self.packets = rdpcap(fname) 
        self.responses = list()

    def get_responses(self):
        streams = collections.defaultdict(bytes)
        for packet in self.packets:
            if packet.haslayer(TCP):
                payload = bytes(packet[TCP].payload)
                if payload:
                    header = get_header(payload)
                    if header is not None:
                        streams[packet[TCP].sport] = payload
                    else:
                        streams[packet[TCP].sport] += payload

        for sport, payload in streams.items():
            header = get_header(payload)
            if header is not None:
                self.responses.append(Response(header=header, payload=payload))

    def write(self, content_name):
        for i, response in enumerate(self.responses):
            content, content_type = extract_content(response, content_name)
            if content and content_type:
                content_type = content_type.split(';')[0].strip()
                fname = os.path.join(OUTDIR, f'ex_{i}.{content_type}')
                print(f'[*] Success! Writing extracted file to: {fname}')
                with open(fname, 'wb') as f:
                    f.write(content)

if __name__ == '__main__':
    if not os.path.exists(OUTDIR):
        os.makedirs(OUTDIR)
        
    print(f"[*] Analyzing PCAP file from: {PCAP_FILE}")
    if not os.path.exists(PCAP_FILE):
        print(f"[-] Error: File {PCAP_FILE} not found! Check your path.")
        sys.exit(1)
        
    recapper = Recapper(PCAP_FILE)
    recapper.get_responses()
    recapper.write('image')
    print("[*] Processing complete. Check your extracted_pictures folder!")
