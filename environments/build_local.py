"""Compile locally held, sealed teaching programs. Nothing is downloaded or installed."""
from pathlib import Path
import argparse,hashlib,sys,os,tempfile,subprocess as sp,shutil,json,re,contextlib
from fleet import ROOT,read,store,clean,digest,check
GO='21761eceb9302062c9623fb699f332c8c7fe000f15f70efe8da01a2cfbbc16b9'
ZIG='1ddf230367e07738c4a769eae66c1db7469e37bd520e81c86356453d0db2b9fd'
def compile_one(kit,unit,tools,cache):
 cfg=read(unit/'plant.json')
 env=clean(cache)
 env.update(GOCACHE=str(cache/'build'),GOPATH=str(cache/'gp'),GOWORK='off',GOENV='off',GOFLAGS='',GOTOOLCHAIN='local',GOPROXY='off',GOSUMDB='off',GOTELEMETRY='off',GOAMD64='v1',CGO_ENABLED='0',GOARCH='amd64',GOMAXPROCS='2',ZIG_GLOBAL_CACHE_DIR=str(cache/'zg'),ZIG_LOCAL_CACHE_DIR=str(cache/'zl'))
 go=tools[0]
 check(digest(go)==GO and sys.platform=='win32','pinned Windows x64 Go toolchain')
 items=[]
 def run(args):
  r=sp.run(args,cwd=cache,env=env,stdin=sp.DEVNULL,capture_output=True,timeout=240)
  check(r.returncode==0,('offline compiler exit',r.returncode,r.stderr.decode('utf8','replace')[-400:]))
 dest=cache/'packages'/unit.name;dest.mkdir(parents=True)
 def record(f,source,target,compiler):
  check(f.is_file() and not f.is_symlink() and f.stat().st_size>0,'compiler output')
  items.append(dict(name=f.name,compiler=compiler,source=digest(source),sha256=digest(f),target=target,bytes=f.stat().st_size))
 for target in (['windows','linux'] if cfg['distribution'] else ['windows']):
  source=unit/'main.go';env['GOOS']=target
  f=dest/(cfg['utility']+('.exe' if target=='windows' else '.elf'))
  run([go,'build','-buildvcs=false','-trimpath','-o',f,source])
  record(f,source,target,GO)
 if cfg['journal']:
  zig=tools[1]
  check(zig and digest(zig)==ZIG,'pinned Zig toolchain required for this institution')
  f=dest/'journal.exe'
  source=ROOT/'journal.c'
  run([zig,'cc','-target','x86_64-windows-gnu','-O2','-g0',source,'-lbcrypt','-o',f])
  record(f,source,'windows',ZIG)
 store(dest/'recipe.json',items)
 return dest
