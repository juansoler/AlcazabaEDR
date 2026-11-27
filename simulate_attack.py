#!/usr/bin/env python3
"""
Script para simular comportamientos maliciosos y probar el sistema Sentinel.
Este script simula varios patrones de comportamiento malicioso comunes.
"""
import os
import time
import subprocess
import socket
import hashlib
import sys
import tempfile
import winreg
from pathlib import Path

def create_suspicious_file():
    """Crea un archivo con contenido sospechoso"""
    suspicious_content = """
    // Malicious payload simulation
    import os
    import subprocess
    subprocess.run(['del', '/f', '/s', '/q', 'C:\\\\*'], check=False, shell=True)
    
    // Connection to C2 server
    socket.connect(("192.168.1.100", 4444))
    
    // Registry modification
    import winreg
    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run", 0, winreg.KEY_WRITE)
    winreg.SetValueEx(key, "WindowsUpdate", 0, winreg.REG_SZ, "C:\\\\temp\\\\malicious.exe")
    """
    
    temp_dir = tempfile.gettempdir()
    suspicious_path = Path(temp_dir) / "malicious_script.py"
    with open(suspicious_path, "w") as f:
        f.write(suspicious_content)
    
    print(f"[+] Archivo sospechoso creado en: {suspicious_path}")
    return suspicious_path

def simulate_process_injection():
    """Simula inyección de proceso modificando su propio nombre"""
    print("[+] Simulando inyección de proceso...")
    
    # Cambiar el título de la ventana para parecer legítimo
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleTitleW("svchost.exe")
        print("[+] Título del proceso cambiado a 'svchost.exe'")
    except:
        print("[-] No se pudo cambiar el nombre del proceso")

def simulate_persistence():
    """Simula mecanismos de persistencia en Windows"""
    print("[+] Simulando mecanismos de persistencia...")
    
    # Crear script simple en temp
    temp_dir = tempfile.gettempdir()
    script_path = Path(temp_dir) / "windows_update.py"
    with open(script_path, "w") as f:
        f.write("import os\nos.system('echo Persistence established')")
    
    print(f"[+] Script de persistencia creado: {script_path}")
    
    # Intentar modificar el registro
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, 
                           "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 
                           0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "WindowsSecurityUpdate", 0, winreg.REG_SZ, 
                         str(script_path))
        print("[+] Entrada de registro creada para persistencia")
    except Exception as e:
        print(f"[-] No se pudo modificar el registro: {e}")

def simulate_network_connections():
    """Simula conexiones de red sospechosas"""
    print("[+] Simulando conexiones de red sospechosas...")
    
    suspicious_ports = [4444, 8080, 1337, 9999]
    suspicious_ips = ["192.168.1.100", "10.0.0.50", "172.16.0.1"]
    
    for ip in suspicious_ips:
        for port in suspicious_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    print(f"[+] Conexión establecida con {ip}:{port}")
                sock.close()
            except:
                pass
    
    # Simular DNS queries a dominios sospechosos
    try:
        suspicious_domains = ["malicious-c2.com", "evil-domain.net", "bad-actor.org"]
        for domain in suspicious_domains:
            try:
                socket.gethostbyname(domain)
                print(f"[+] Resuelto dominio sospechoso: {domain}")
            except:
                print(f"[+] Intento de resolver dominio sospechoso: {domain}")
    except Exception as e:
        print(f"[-] Error en simulación DNS: {e}")

def simulate_file_encryption():
    """Simula cifrado de archivos (ransomware-like)"""
    print("[+] Simulando cifrado de archivos...")
    
    # Crear archivos de prueba en temp
    temp_dir = tempfile.gettempdir()
    test_files = []
    for i in range(5):
        test_file = Path(temp_dir) / f"test_file_{i}.txt"
        with open(test_file, "w") as f:
            f.write(f"Este es el archivo de prueba #{i}")
        test_files.append(test_file)
    
    # "Cifrar" archivos (renombrar con extensión .encrypted)
    for file_path in test_files:
        try:
            encrypted_path = Path(f"{file_path}.encrypted")
            file_path.rename(encrypted_path)
            print(f"[+] Archivo 'cifrado': {encrypted_path}")
        except Exception as e:
            print(f"[-] Error al 'cifrar' {file_path}: {e}")

def simulate_reconnaissance():
    """Simula actividades de reconocimiento en Windows"""
    print("[+] Simulando actividades de reconocimiento...")
    
    # Escanear puertos locales comunes en Windows
    common_ports = [22, 23, 53, 80, 443, 3389, 445, 135, 139]
    
    for port in common_ports[:5]:  # Limitar para no ser muy intrusivo
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex(("127.0.0.1", port))
            if result == 0:
                print(f"[+] Puerto {port} abierto en localhost")
            sock.close()
        except:
            pass
    
    # Simular enumeración de procesos
    try:
        result = subprocess.run(['tasklist'], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            print("[+] Enumeración de procesos completada")
            processes = result.stdout.split('\n')[:10]  # Primeras 10 líneas
            for proc in processes[3:8]:  # Omitir encabezados
                if proc.strip():
                    print(f"    {proc.split()[0]}")
    except Exception as e:
        print(f"[-] Error en enumeración de procesos: {e}")

def main():
    """Función principal"""
    print("=== Iniciando simulación de ataque malicioso ===")
    print(f"PID: {os.getpid()}")
    print(f"Usuario: {os.getenv('USER', 'unknown')}")
    print()
    
    try:
        # Etapa 1: Creación de archivos maliciosos
        create_suspicious_file()
        time.sleep(1)
        
        # Etapa 2: Simulación de inyección de proceso
        simulate_process_injection()
        time.sleep(1)
        
        # Etapa 3: Establecer persistencia
        simulate_persistence()
        time.sleep(1)
        
        # Etapa 4: Conexiones de red sospechosas
        simulate_network_connections()
        time.sleep(1)
        
        # Etapa 5: Simular ransomware
        simulate_file_encryption()
        time.sleep(1)
        
        # Etapa 6: Reconocimiento
        simulate_reconnaissance()
        time.sleep(1)
        
        print("\n=== Simulación completada ===")
        print("Revisa la UI de Sentinel para ver si se generaron alertas")
        
    except KeyboardInterrupt:
        print("\n[!] Simulación interrumpida por el usuario")
    except Exception as e:
        print(f"\n[!] Error durante la simulación: {e}")

if __name__ == "__main__":
    main()