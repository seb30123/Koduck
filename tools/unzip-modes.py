"""Extrait une archive .zip en gardant les droits Unix (zipfile les perd) et remonte d'un cran
si tout est dans un seul dossier. Usage : python3 -I unzip-modes.py <archive> <dest>
Avec --list : affiche les chemins exécutables (relatifs à <dest> après remontée), sans extraire."""
import os, sys, zipfile

def entries(z):
    names = [i.filename for i in z.infolist()]
    tops = {n.split("/", 1)[0] for n in names if n.strip("/")}
    strip = ""
    if len(tops) == 1 and all("/" in n for n in names if n.strip("/")):
        strip = next(iter(tops)) + "/"
    for i in z.infolist():
        rel = i.filename[len(strip):] if strip and i.filename.startswith(strip) else i.filename
        if rel.strip("/"):
            yield i, rel

def main():
    args = [a for a in sys.argv[1:] if a != "--list"]
    listing = "--list" in sys.argv
    archive, dest = args[0], args[1]
    with zipfile.ZipFile(archive) as z:
        for i, rel in entries(z):
            mode = (i.external_attr >> 16) & 0o7777
            if listing:
                if not i.is_dir() and mode & 0o111:
                    print(rel)
                continue
            out = os.path.join(dest, rel)
            if i.is_dir():
                os.makedirs(out, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with z.open(i) as src, open(out, "wb") as dst:
                dst.write(src.read())
            os.chmod(out, 0o755 if mode & 0o111 else 0o644)

main()
