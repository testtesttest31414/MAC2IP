import scapy.all as scapy
import socket
import netifaces

def get_local_network_range():
    """
    Automatically determines the local network IP and subnet to create a network range.
    For example, if the IP is 192.168.1.10 and netmask is 255.255.255.0,
    it returns '192.168.1.0/24'.
    Returns None if it cannot determine the network range.
    """
    try:
        # Find the default gateway interface
        default_gateway = netifaces.gateways()['default'][netifaces.AF_INET]
        interface = default_gateway[1]
        
        # Get the addresses for that interface
        addrs = netifaces.ifaddresses(interface)
        inet_info = addrs[netifaces.AF_INET][0]
        
        ip_address = inet_info['addr']
        netmask = inet_info['netmask']
        
        # Calculate network address by ANDing IP and netmask
        ip_parts = list(map(int, ip_address.split('.')))
        mask_parts = list(map(int, netmask.split('.')))
        
        net_parts = [ip_parts[i] & mask_parts[i] for i in range(4)]
        network_address = ".".join(map(str, net_parts))
        
        # Calculate CIDR prefix
        cidr = sum([bin(int(x)).count('1') for x in netmask.split('.')])
        
        return f"{network_address}/{cidr}"
        
    except Exception as e:
        print(f"[-] Could not automatically determine network range: {e}")
        print("[!] Please specify the network range manually (e.g., '192.168.1.0/24').")
        return None

def find_ip_from_mac(target_mac, network_range):
    """
    Scans a network to find the IP address corresponding to a given MAC address.

    Args:
        target_mac (str): The MAC address to search for (e.g., "e4:5f:01:2d:3e:4f").
        network_range (str): The network range to scan in CIDR notation (e.g., "192.168.1.0/24").

    Returns:
        str: The IP address of the device if found, otherwise None.
    """
    print(f"[*] Scanning network {network_range} for MAC {target_mac}...")
    
    # Normalize the target MAC address to lowercase for consistent comparison
    target_mac = target_mac.lower()

    # 1. Create an ARP request packet
    # pdst (packet destination) is set to the entire network range
    arp_request = scapy.ARP(pdst=network_range)

    # 2. Create an Ethernet frame to broadcast the ARP request
    # The destination MAC 'ff:ff:ff:ff:ff:ff' is the broadcast address
    broadcast_frame = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")

    # 3. Combine the Ethernet frame and ARP request into a single packet
    arp_broadcast_packet = broadcast_frame / arp_request

    # 4. Send the packet and receive responses
    # srp() sends packets and receives answers. [0] gets the answered list.
    # timeout=2 waits 2 seconds for responses.
    # verbose=False hides the detailed sending/receiving messages.
    answered_list = scapy.srp(arp_broadcast_packet, timeout=2, verbose=False)[0]

    # 5. Process the responses
    for element in answered_list:
        # element[1] is the response packet, which contains the source IP and MAC
        client_mac = element[1].hwsrc.lower()
        client_ip = element[1].psrc

        if client_mac == target_mac:
            print(f"[+] Found it! MAC: {client_mac} -> IP: {client_ip}")
            return client_ip
            
    print(f"[-] Could not find a device with MAC address {target_mac} in the network.")
    return None

if __name__ == "__main__":
    # --- IMPORTANT ---
    # This script must be run with administrator/root privileges.
    # e.g., sudo python your_script_name.py
    
    # MAC address to search for. Replace this with the one you're looking for.
    mac_to_find = "e4:5f:01:2d:3e:4f" 

    # Automatically detect the network range
    net_range = get_local_network_range()

    if net_range:
        # Call the function with the target MAC and the detected network range
        found_ip = find_ip_from_mac(mac_to_find, net_range)

        print("\n" + "="*40)
        if found_ip:
            print(f"✅  The IP address for {mac_to_find} is {found_ip}")
        else:
            print(f"❌  No device with MAC {mac_to_find} was found on the network.")
        print("="*40)

