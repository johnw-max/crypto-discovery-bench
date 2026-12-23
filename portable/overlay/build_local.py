"""Compile locally held, sealed teaching programs. Nothing is downloaded or installed."""
from pathlib import Path
import argparse,hashlib,sys,os,tempfile,subprocess as sp,shutil,json,re,contextlib
from fleet import ROOT,read,store,clean,digest,check
GO='d9a2fa19c7ef8b57f420012c21f49f235c46f08a68c12077d9c753dbb6ccdc34'
CC='a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f'
def compile_one(kit,unit,tools,cache):
 cfg=read(unit/'plant.json')
 env=clean(cache)
 env.update(GOCACHE=str(cache/'build'),GOPATH=str(cache/'gp'),GOWORK='off',GOENV='off',GOFLAGS='',GOTOOLCHAIN='local',GOPROXY='off',GOSUMDB='off',GOTELEMETRY='off',GOAMD64='v1',CGO_ENABLED='0',GOARCH='amd64',GOMAXPROCS='2',ZIG_GLOBAL_CACHE_DIR=str(cache/'zg'),ZIG_LOCAL_CACHE_DIR=str(cache/'zl'))
 go=tools[0]
 check(digest(go)==GO and sys.platform=='linux','pinned Linux x64 Go toolchain')
 items=[]
 def run(args):
  r=sp.run(args,cwd=cache,env=env,stdin=sp.DEVNULL,capture_output=True,timeout=240)
  check(r.returncode==0,('offline compiler exit',r.returncode,r.stderr.decode('utf8','replace')[-400:]))
 dest=cache/'packages'/unit.name;dest.mkdir(parents=True)
 def record(f,source,target,compiler):
  check(f.is_file() and not f.is_symlink() and f.stat().st_size>0,'compiler output')
  items.append(dict(name=f.name,compiler=compiler,source=digest(source),sha256=digest(f),target=target,bytes=f.stat().st_size))
 for target in (['linux','windows'] if cfg['distribution'] else ['linux']):
  source=unit/'main.go';env['GOOS']=target
  f=dest/(cfg['utility']+('.exe' if target=='windows' else '.elf'))
  run([go,'build','-buildvcs=false','-trimpath','-o',f,source])
  record(f,source,target,GO)
 if cfg['journal']:
  cc=tools[1]
  check(cc and digest(cc)==CC,'pinned Linux compiler required for this institution')
  f=dest/'journal.elf'
  source=ROOT/'journal.c'
  run([cc,'-O2','-g0',source,'-lcrypto','-o',f])
  record(f,source,'linux',CC)
 store(dest/'recipe.json',items)
 return dest
