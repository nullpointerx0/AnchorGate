"""Package tracked device launchers and a verified local git bundle into role kits."""
from __future__ import annotations
import argparse
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--bundle',required=True); parser.add_argument('--out',default='dist')
    args=parser.parse_args(); root=Path(__file__).resolve().parents[1]; out=Path(args.out); out.mkdir(parents=True,exist_ok=True)
    bundle=Path(args.bundle)
    if not bundle.is_file(): raise SystemExit('Bundle missing')
    windows={'run-me-first.cmd':'scripts/win/run-me-first.cmd','setup-device.ps1':'scripts/win/setup-device.ps1','device-check.ps1':'scripts/win/device-check.ps1','RUNSHEET.md':'docs/RUNSHEET_TEAMMATE_A.md'}
    mac={'setup-device.sh':'scripts/setup-device.sh','device-check.sh':'scripts/device-check.sh','RUNSHEET.md':'docs/RUNSHEET_TEAMMATE_B.md'}
    for name,files in [('kit-teammate-a-windows.zip',windows),('kit-teammate-b-macos.zip',mac)]:
        with ZipFile(out/name,'w',ZIP_DEFLATED) as z:
            z.write(bundle,'p5-demo.bundle')
            z.write(root/'scripts/setup-device.py','setup-device.py')
            for target,source in files.items():
                content=(root/source).read_bytes()
                if target.endswith(('.sh', '.cmd')):
                    content=content.replace(b'\r\n',b'\n')
                    if target.endswith('.cmd'):
                        content=content.replace(b'\n',b'\r\n')
                z.writestr(target,content)
            if name.startswith('kit-teammate-a'):
                z.writestr('demo-benign.ps1',"param([Parameter(Mandatory=$true,Position=0)][string]$Gateway)\n& \"$PSScriptRoot/AnchorGate-device/scripts/win/demo-benign.ps1\" -Gateway $Gateway\n")
            else:
                for role in ('attack-a','attack-b','attack-c','lookalike'):
                    z.writestr(f'demo-{role}.sh',f'#!/bin/sh\nexec sh "$(dirname "$0")/AnchorGate-device/scripts/demo-{role}.sh" "$@"\n')
        print(out/name)

if __name__=='__main__': main()
