"""
Network device scanner API endpoint.
Scans the local network and returns connected devices.
"""
import subprocess
import re
import asyncio
from fastapi import APIRouter

router = APIRouter()

def scan_network():
    """Scan network using ARP table."""
    devices = []
    
    try:
        # Ping sweep to populate ARP
        subnet = "192.168.100"
        for i in range(1, 255):
            subprocess.Popen(
                f"ping -n 1 -w 30 {subnet}.{i}",
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, shell=True
            )
        
        import time
        time.sleep(3)
        
        # Read ARP table
        result = subprocess.run("arp -a", capture_output=True, text=True, shell=True)
        
        for line in result.stdout.splitlines():
            match = re.match(r'\s+(192\.168\.100\.\d+)\s+([\w-]+)\s+dynamic', line)
            if match:
                ip = match.group(1)
                mac = match.group(2).replace('-', ':').upper()
                devices.append({"ip": ip, "mac": mac})
    except Exception:
        pass
    
    return devices


def get_devices_fast():
    """Get devices from current ARP cache (no scan delay)."""
    devices = []
    try:
        result = subprocess.run("arp -a", capture_output=True, text=True, shell=True)
        hostname = subprocess.run("hostname", capture_output=True, text=True, shell=True).stdout.strip()
        
        for line in result.stdout.splitlines():
            match = re.match(r'\s+(192\.168\.100\.\d+)\s+([\w-]+)\s+dynamic', line)
            if match:
                ip = match.group(1)
                mac = match.group(2).replace('-', ':').upper()
                
                # Identify device type from MAC prefix (OUI)
                name, device_type = identify_device(mac, ip, hostname)
                
                devices.append({
                    "ip": ip,
                    "mac": mac,
                    "name": name,
                    "type": device_type
                })
    except Exception as e:
        pass
    
    return devices


def identify_device(mac, ip, hostname):
    """Identify device from MAC OUI prefix."""
    prefix = mac[:8].upper()
    
    # Known OUI prefixes
    oui_db = {
        "D8:0A:60": ("Huawei Router (HG8145X6)", "router"),
        "00:1A:2B": ("Apple Device", "phone"),
        "AC:DE:48": ("Samsung Device", "phone"),
        "F8:E4:3B": ("OPPO Device", "phone"),
        "3C:06:30": ("Apple iPhone", "phone"),
        "A4:83:E7": ("Samsung Galaxy", "phone"),
        "DC:A6:32": ("Raspberry Pi", "iot"),
        "B8:27:EB": ("Raspberry Pi", "iot"),
        "50:02:91": ("Xiaomi Device", "phone"),
        "64:A2:F9": ("Xiaomi Device", "phone"),
        "FC:A1:83": ("vivo Device", "phone"),
        "74:40:BE": ("Hewlett Packard", "laptop"),
        "3C:2E:FF": ("Apple Device", "phone"),
    }
    
    # Check if it's the router gateway
    if ip.endswith(".1"):
        return "Huawei HG8145X6 (Router)", "router"
    
    # Check OUI database
    for oui_prefix, (name, dtype) in oui_db.items():
        if prefix.startswith(oui_prefix):
            return name, dtype
    
    # Random MAC (02:xx) = Android phone with randomized MAC
    if mac.startswith("02:") or mac.startswith("F6:") or mac.startswith("DA:") or mac.startswith("4E:"):
        return f"Mobile Device ({ip.split('.')[-1]})", "phone"
    
    return f"Device ({ip.split('.')[-1]})", "unknown"


@router.get("/network/devices")
async def get_network_devices():
    """API endpoint to get connected network devices."""
    devices = get_devices_fast()
    return {
        "devices": devices,
        "total": len(devices),
        "network": "192.168.100.0/24"
    }
