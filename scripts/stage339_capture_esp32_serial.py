#!/usr/bin/env python3
"""Append raw ESP-IDF serial monitor bytes to a file for Stage339 verification.

Run on the Windows host (pyserial required). The ESP-IDF monitor MUST be closed
because both processes cannot open the same COM port. This script has no BLE
radio access and never interprets events; it merely records serial bytes.
"""
import argparse
from pathlib import Path
import sys

def capture(port,baud,output):
    try:import serial
    except ImportError as e:raise RuntimeError('Install pyserial in the Windows Python environment') from e
    output=Path(output).expanduser().resolve()
    output.parent.mkdir(parents=True,exist_ok=True)
    if output.exists() and output.is_symlink():raise ValueError('Output cannot be a symbolic link')
    print(f'Capturing ESP32 serial {port}, {baud} baud => {output}',flush=True)
    print('Close ESP-IDF monitor first. Ctrl+C stops capture; file is not deleted.',flush=True)
    with serial.Serial(port,baudrate=baud,timeout=1) as src, output.open('ab',buffering=0) as sink:
        while True:
            chunk=src.read(4096)
            if chunk:sink.write(chunk)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port',required=True,help='Windows COM port of ESP32, e.g. COM5')
    p.add_argument('--baud',type=int,default=115200)
    p.add_argument('--out',required=True,type=Path)
    p.add_argument('--ack-owned-esp32',action='store_true')
    a=p.parse_args(argv)
    if not a.ack_owned_esp32 or a.baud<=0:
        p.error('Only capture an owned ESP32 after --ack-owned-esp32 and valid --baud')
    try:capture(a.port,a.baud,a.out)
    except KeyboardInterrupt:print('\nSerial capture stopped; existing log preserved.')
    except (OSError,ValueError,RuntimeError) as e:
        print('STOP:',e,file=sys.stderr);return 2
    return 0
if __name__=='__main__':sys.exit(main())
