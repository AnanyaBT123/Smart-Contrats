import os,json,pathlib,subprocess
root=pathlib.Path('datasets/external'); names=['paper1-annotated','DAppSCAN','SolidiFI-benchmark','scone-bench','smartbugs-curated','smartbugs-wild']; results=[]
def ext(p):
 s=str(p.resolve()); return '\\\\?\\\\'+s.replace('/','\\\\') if os.name=='nt' and not s.startswith('\\\\?\\\\') else s
for name in names:
 repo=root/name
 raw=subprocess.check_output(['git','-C',str(repo),'ls-tree','-r','-z','--full-tree','HEAD']); entries=[]
 for rec in raw.split(b'\0'):
  if not rec: continue
  meta,n=rec.split(b'\t',1); mode,kind,oid=meta.decode().split();
  if kind=='blob': entries.append(n.decode('utf8','surrogateescape'))
 missing=[]; zero=[]; lfs=[]
 for rel in entries:
  p=repo/pathlib.PurePosixPath(rel); q=ext(p)
  if not os.path.isfile(q): missing.append(rel); continue
  sz=os.path.getsize(q)
  if sz==0: zero.append(rel)
  if sz<200:
   try:
    with open(q,'rb') as f: data=f.read(200)
    if data.startswith(b'version https://git-lfs.github.com/spec/v1'): lfs.append(rel)
   except OSError: missing.append(rel)
 status=subprocess.check_output(['git','-C',str(repo),'status','--porcelain'],text=True).splitlines()
 results.append({'dataset':name,'tracked_files':len(entries),'missing_files':len(set(missing)),'missing_examples':missing[:10],'zero_byte_files':len(zero),'zero_examples':zero[:10],'lfs_pointer_files':len(lfs),'git_status_entries':len(status)})
 print(json.dumps(results[-1]),flush=True)
pathlib.Path('datasets/normalized/worktree_integrity.json').write_text(json.dumps(results,indent=2),encoding='utf8')
