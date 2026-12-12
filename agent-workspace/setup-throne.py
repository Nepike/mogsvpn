import os, sys, sqlite3, json, subprocess, time, ntpath
from pathlib import Path
from contextlib import closing
KEY='extra_core_paths'
EXE='C:/Program Files/Tailscale/tailscaled.exe'
def read(c):
    raw=c.execute('SELECT value FROM settings WHERE key=?',(KEY,)).fetchone()[0]
    paths=json.loads(raw)
    if not isinstance(paths,list) or not all(isinstance(p,str) for p in paths): raise ValueError('Unexpected paths')
    return raw,paths
def closed():
    subprocess.run(['powershell.exe','-NoProfile','-Command',"""$ErrorActionPreference='Stop'
    if(Get-Process Throne -ErrorAction SilentlyContinue){throw 'Exit Throne from tray first. Do not kill Guard.'}
    """],check=True)
def run(mode,db,folder,check):
    if mode!='status':check()
    with closing(sqlite3.connect(db.as_uri()+'?mode='+('ro' if mode=='status' else 'rw'),uri=True,timeout=4)) as c:
        if mode!='status':c.execute('BEGIN IMMEDIATE')
        raw,paths=read(c)
        print('Current:',raw)
        if mode=='status':return
        if c.execute("SELECT value FROM settings WHERE key='kill_switch'").fetchone()!=('true',):raise ValueError('Unexpected Kill Switch setting')
        others=[p for p in paths if ntpath.normcase(p)!=ntpath.normcase(EXE)]
        folder.mkdir(parents=True,exist_ok=True)
        marker=folder/'original.json'
        if mode=='apply':
            if len(others)!=len(paths):print('Already listed. No change or backup needed.');return
            new=json.dumps(paths+[EXE],ensure_ascii=False,separators=(',',':'))
        elif mode=='rollback':
            if not marker.exists():
                print('No recorded addition by this tool. Nothing to roll back.')
                return
            before=marker.read_text(encoding='utf8')
            if len(others)==len(paths):print('Already absent');return
            new=before if json.loads(before)==others else json.dumps(others)
        else:raise ValueError(mode)
        backup=folder/(str(time.time_ns())+'-'+mode+'.sqlite')
        with closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)) as src,closing(sqlite3.connect(str(backup))) as dst:
            src.backup(dst)
            if dst.execute('PRAGMA quick_check').fetchall()!=[('ok',)] or read(dst)[0]!=raw:raise ValueError('Backup verification failed')
        print('Verified backup:',backup)
        if mode=='apply':marker.write_text(raw,encoding='utf8')
        check()
        if c.execute('UPDATE settings SET value=? WHERE key=? AND value=?',(new,KEY,raw)).rowcount!=1 or read(c)[0]!=new:raise ValueError('Update failed')
        c.commit()
        if mode=='rollback':marker.unlink()
        print('Saved:',read(c)[0])
if __name__=='__main__':
    root=Path(os.environ['LOCALAPPDATA'])
    import argparse
    parser=argparse.ArgumentParser(description='Manage the Tailscale process exception in Throne.')
    parser.add_argument('mode',choices=['status','apply','rollback'])
    mode=parser.parse_args().mode
    if mode=='apply':
        import hashlib
        if hashlib.sha256(Path(EXE).read_bytes()).hexdigest()!='5d482c8fe7b9b4c1a4172ebcd7ec9dcae2049f1b5cc83fa041469c78b80ac390':raise ValueError('Tailscale binary changed')
    run(mode,root/'Throne/config/throne.db',root/'ThroneWorkspaceBackup',closed)

