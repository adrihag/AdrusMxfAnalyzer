#!/usr/bin/env python3
"""AdrusMxfAnalyzer - controle d'integrite d'un fichier MXF.

Genere un rapport HTML (a transmettre au client) et un JSON (machine).
Dependances : Python >= 3.8 (bibliotheque standard) + ffmpeg/ffprobe dans le PATH.
Voir README.md.
"""
import argparse
import datetime
import hashlib
import html
import json
import os
import shutil
import statistics
import struct
import subprocess
import sys
import time

VERSION = "1.0.0"
KLV_PREFIX = bytes.fromhex("060e2b34")
PARTITION_PREFIX = bytes.fromhex("060e2b34020501010d01020101")
INDEX_KEY = bytes.fromhex("060e2b34025301010d01020101100100")
RIP_KEY = bytes.fromhex("060e2b34020501010d01020101110100")
ESSENCE_PREFIX = bytes.fromhex("060e2b34010201010d010301")
PART_KIND = {2: "Header", 3: "Body", 4: "Footer"}
PART_STATUS = {1: "ouverte/incomplete", 2: "fermee/incomplete", 3: "ouverte/complete", 4: "fermee/complete"}
ITEM_TYPE = {0x05: "Systeme (CP)", 0x14: "Systeme (GC)", 0x15: "Image", 0x16: "Son", 0x17: "Donnees", 0x18: "Compose"}

OK, INFO, WARN, FAIL = "OK", "INFO", "WARN", "FAIL"


class Report:
    def __init__(self):
        self.checks = []   # (level, category, title, detail)
        self.issues = []   # dict(time, tc, offset, category, message)
        self.info = {}
        self.tables = {}

    def check(self, level, cat, title, detail=""):
        self.checks.append(dict(level=level, category=cat, title=title, detail=detail))

    def issue(self, cat, msg, time_s=None, tc=None, offset=None):
        self.issues.append(dict(category=cat, message=msg, time=time_s, timecode=tc, offset=offset))

    def verdict(self):
        levels = {c["level"] for c in self.checks}
        if FAIL in levels:
            return FAIL
        if WARN in levels:
            return WARN
        return OK


# ---------------------------------------------------------------- utilitaires
def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)


def find_tool(name, override_dir=None):
    if override_dir:
        for cand in (name, name + ".exe"):
            p = os.path.join(override_dir, cand)
            if os.path.isfile(p):
                return p
    return shutil.which(name)


def fps_of(rate):
    try:
        n, d = rate.split("/")
        return float(n) / float(d)
    except Exception:
        return 25.0


def frames_to_tc(n, fps, drop=False):
    n = int(n)
    nominal = int(round(fps))
    if drop and nominal in (30, 60):
        k = 2 if nominal == 30 else 4
        per10 = nominal * 600 - 9 * k
        permin = nominal * 60 - k
        d, m = divmod(n, per10)
        n += 9 * k * d + (k * ((m - k) // permin) if m >= k else 0)
    ff = n % nominal
    s = n // nominal
    sep = ";" if drop else ":"
    return "%02d:%02d:%02d%s%02d" % (s // 3600 % 24, s // 60 % 60, s % 60, sep, ff)


def tc_to_frames(tc, fps):
    drop = ";" in tc
    h, m, s, f = [int(x) for x in tc.replace(";", ":").split(":")]
    nominal = int(round(fps))
    n = ((h * 60 + m) * 60 + s) * nominal + f
    if drop and nominal in (30, 60):
        k = 2 if nominal == 30 else 4
        tm = h * 60 + m
        n -= k * (tm - tm // 10)
    return n, drop


def human_size(n):
    for u in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or u == "To":
            return "%.2f %s" % (n, u) if u != "o" else "%d o" % n
        n /= 1024.0


def human_time(s):
    return "%02d:%02d:%06.3f" % (s // 3600, s // 60 % 60, s % 60)


# ---------------------------------------------------------- analyse structure
def read_ber(f):
    b = f.read(1)
    if not b:
        return None, 0
    b = b[0]
    if b < 0x80:
        return b, 1
    n = b & 0x7F
    raw = f.read(n)
    if len(raw) < n or n > 8:
        return None, 1 + len(raw)
    return int.from_bytes(raw, "big"), 1 + n


def parse_local_set(data):
    out, i = {}, 0
    while i + 4 <= len(data):
        tag, ln = struct.unpack(">HH", data[i:i + 4])
        out[tag] = data[i + 4:i + 4 + ln]
        i += 4 + ln
    return out


def analyze_structure(path, rep, progress):
    size = os.path.getsize(path)
    partitions, essence, index_segs = [], {}, []
    packages = []          # ensemble de pistes vues par "content package"
    cur = None
    rip = None
    junk = []              # zones illisibles
    truncated = None
    first_pic_track = None
    f = open(path, "rb")
    head = f.read(65536 + 16)
    base = None
    for i in range(0, min(len(head) - 16, 65536 + 1)):
        if head[i:i + 13] == PARTITION_PREFIX:
            base = i
            break
    if base is None:
        rep.check(FAIL, "Structure", "Aucune partition MXF trouvee en debut de fichier",
                  "Les 64 premiers Ko ne contiennent pas de Partition Pack : le fichier n'est pas un MXF valide ou son debut est corrompu.")
        rep.issue("Structure", "Pas de partition d'en-tete (header partition) en debut de fichier", offset=0)
        f.close()
        return None
    if base:
        rep.check(INFO, "Structure", "Run-in de %d octets avant la partition d'en-tete" % base)

    pos = base
    last_report = time.time()
    nkl = 0
    while pos + 17 <= size:
        f.seek(pos)
        key = f.read(16)
        ln, lnlen = read_ber(f)
        if key[:4] != KLV_PREFIX or ln is None:
            # KLV desynchronise : recherche du prochain en-tete KLV
            start = pos
            found = None
            f.seek(pos + 1)
            chunk_pos = pos + 1
            while chunk_pos < size:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                j = chunk.find(KLV_PREFIX)
                if j >= 0:
                    found = chunk_pos + j
                    break
                chunk_pos += len(chunk)
            end = found if found is not None else size
            junk.append((start - base, end - start))
            rep.issue("Structure", "Octets illisibles (KLV invalide) sur %d octets" % (end - start), offset=start - base)
            if found is None:
                break
            pos = found
            continue
        vpos = pos + 16 + lnlen
        nkl += 1
        if vpos + ln > size:
            truncated = (pos - base, ln, size - vpos)
            rep.issue("Structure", "Element KLV tronque : annonce %d octets, %d disponibles (fin de fichier prematuree)"
                      % (ln, size - vpos), offset=pos - base)
            break

        if key[:13] == PARTITION_PREFIX and key[13] in PART_KIND and ln >= 80:
            f.seek(vpos)
            v = f.read(min(ln, 4096))
            major, minor, kag, this_p, prev_p, foot_p, hdr_bc, idx_bc, idx_sid, body_off, body_sid = \
                struct.unpack(">HHIQQQQQIQI", v[:64])
            partitions.append(dict(
                n=len(partitions), kind=PART_KIND[key[13]], status=key[14], offset=pos - base,
                major=major, minor=minor, kag=kag, this=this_p, prev=prev_p, footer=foot_p,
                hdr_bytes=hdr_bc, idx_bytes=idx_bc, idx_sid=idx_sid, body_sid=body_sid,
                body_offset=body_off, op=v[64:80].hex()))
        elif key[:16] == INDEX_KEY or (key[:13] == INDEX_KEY[:13] and key[13] == 0x10):
            f.seek(vpos)
            ls = parse_local_set(f.read(ln))
            try:
                start = struct.unpack(">q", ls[0x3F0C])[0]
                dur = struct.unpack(">q", ls[0x3F0D])[0]
                index_segs.append((start, dur, pos - base))
            except Exception:
                index_segs.append((None, None, pos - base))
        elif key[:16] == RIP_KEY:
            f.seek(vpos)
            data = f.read(ln)
            pairs = [struct.unpack(">IQ", data[i:i + 12]) for i in range(0, len(data) - 4, 12)]
            rip = dict(offset=pos - base, pairs=pairs, total=struct.unpack(">I", data[-4:])[0] if len(data) >= 4 else None,
                       end=vpos + ln)
        elif key[:12] == ESSENCE_PREFIX[:12] and key[12] in (0x15, 0x16, 0x17, 0x18):
            tid = key[12:16].hex()
            e = essence.setdefault(tid, dict(item=ITEM_TYPE.get(key[12], "?"), count=0, bytes=0, first=pos - base, min=ln, max=ln))
            e["count"] += 1
            e["bytes"] += ln
            e["min"] = min(e["min"], ln)
            e["max"] = max(e["max"], ln)
            if ln == 0:
                rep.issue("Essence", "Element essence de taille 0 (piste %s)" % tid, offset=pos - base)
            if key[12] == 0x15:
                if first_pic_track is None:
                    first_pic_track = tid
                if tid == first_pic_track:
                    if cur is not None:
                        packages.append(cur)
                    cur = dict(offset=pos - base, tracks=set())
            if cur is not None:
                cur["tracks"].add(tid)
        pos = vpos + ln
        if time.time() - last_report > 2:
            progress("   structure : %d%%" % (pos * 100 // size))
            last_report = time.time()
    if cur is not None:
        packages.append(cur)
    f.close()
    return dict(size=size, base=base, partitions=partitions, essence=essence, index=index_segs,
                packages=packages, rip=rip, junk=junk, truncated=truncated, klv_count=nkl,
                first_pic=first_pic_track)


def evaluate_structure(s, rep, fps):
    parts = s["partitions"]
    base = s["base"]
    size = s["size"]
    if not parts:
        rep.check(FAIL, "Partitions", "Aucune partition lisible")
        return
    kinds = [p["kind"] for p in parts]
    if kinds[0] != "Header":
        rep.check(FAIL, "Partitions", "La premiere partition n'est pas une Header Partition", "Lue : %s" % kinds[0])
    else:
        rep.check(OK, "Partitions", "%d partitions lues (1 header, %d body, %d footer)"
                  % (len(parts), kinds.count("Body"), kinds.count("Footer")))
    # Header : etat
    h = parts[0]
    if h["status"] in (1, 2):
        rep.check(WARN, "Partitions", "Header partition %s" % PART_STATUS.get(h["status"]),
                  "La partition n'a pas ete finalisee : l'ecriture du fichier a pu etre interrompue ou l'outil d'export ne l'a pas completee.")
        rep.issue("Structure", "Header partition marquee %s" % PART_STATUS[h["status"]], offset=h["offset"])
    else:
        rep.check(OK, "Partitions", "Header partition %s" % PART_STATUS.get(h["status"], "?"))
    # versions
    vers = {(p["major"], p["minor"]) for p in parts}
    rep.check(INFO, "Partitions", "Version MXF : %s" % ", ".join("%d.%d" % v for v in sorted(vers)),
              "Version majeure 1 ; mineure 2 = SMPTE 377-2004, mineure 3 = 377-2009. Une mineure 2 est ancienne mais lue par tous les outils courants "
              "(MXFInspect l'affiche en avertissement). Ce n'est pas une erreur de contenu.")
    # footer
    foot = [p for p in parts if p["kind"] == "Footer"]
    if not foot:
        rep.check(FAIL, "Partitions", "Footer partition absente",
                  "Le fichier se termine sans partition de pied : il est tres probablement tronque (copie ou ecriture interrompue).")
        rep.issue("Structure", "Footer partition absente (fichier probablement tronque)", offset=size - base)
    else:
        rep.check(OK, "Partitions", "Footer partition presente a l'offset %d" % foot[-1]["offset"])
        if h["footer"] and h["footer"] != foot[-1]["offset"]:
            rep.check(FAIL, "Partitions", "Offset du footer incoherent",
                      "Header annonce %d, footer reel %d." % (h["footer"], foot[-1]["offset"]))
            rep.issue("Structure", "FooterPartition de la header (%d) != footer reel (%d)" % (h["footer"], foot[-1]["offset"]))
        elif not h["footer"]:
            rep.check(WARN, "Partitions", "Header partition ne reference pas le footer (FooterPartition = 0)",
                      "Frequent sur des fichiers ecrits en streaming ; certains lecteurs doivent alors reconstruire l'index.")
    # chainage
    bad = 0
    prev = None
    for p in parts:
        if p["this"] != p["offset"]:
            bad += 1
            rep.issue("Partitions", "Partition #%d : ThisPartition=%d mais offset reel=%d" % (p["n"], p["this"], p["offset"]),
                      offset=p["offset"])
        if prev is not None and p["prev"] != prev["offset"]:
            bad += 1
            rep.issue("Partitions", "Partition #%d : PreviousPartition=%d mais la precedente est a %d"
                      % (p["n"], p["prev"], prev["offset"]), offset=p["offset"])
        prev = p
    if bad:
        rep.check(FAIL, "Partitions", "%d incoherence(s) de chainage des partitions" % bad,
                  "Les pointeurs ThisPartition/PreviousPartition ne correspondent pas a l'emplacement reel : "
                  "fichier recopie/edite sans mise a jour, ou corrompu. Voir la liste des problemes.")
    else:
        rep.check(OK, "Partitions", "Chainage ThisPartition / PreviousPartition coherent")
    # RIP
    rip = s["rip"]
    if rip is None:
        rep.check(WARN, "Random Index Pack", "Random Index Pack absent",
                  "Facultatif, mais l'acces aleatoire (seek) sera plus lent dans certains lecteurs.")
    else:
        offs = {p["offset"] for p in parts}
        badp = [o for _, o in rip["pairs"] if o not in offs]
        if rip["end"] != size:
            rep.check(WARN, "Random Index Pack", "Donnees apres le RIP", "%d octets suivent le RIP." % (size - rip["end"]))
        if badp:
            rep.check(FAIL, "Random Index Pack", "%d entree(s) du RIP ne pointent vers aucune partition" % len(badp))
            rep.issue("RIP", "Entrees RIP invalides : %s" % badp[:5], offset=rip["offset"])
        elif len(rip["pairs"]) != len(parts):
            rep.check(WARN, "Random Index Pack", "RIP : %d entrees pour %d partitions" % (len(rip["pairs"]), len(parts)))
        else:
            rep.check(OK, "Random Index Pack", "RIP coherent (%d entrees)" % len(rip["pairs"]))
    # troncature / octets illisibles
    if s["truncated"]:
        o, ln, av = s["truncated"]
        rep.check(FAIL, "Structure", "Fichier tronque a l'offset %d" % o,
                  "Un element annonce %d octets mais seuls %d restent. Le fichier est incomplet (transfert/copie interrompu)." % (ln, av))
    if s["junk"]:
        tot = sum(j[1] for j in s["junk"])
        rep.check(FAIL, "Structure", "%d zone(s) illisible(s), %s au total" % (len(s["junk"]), human_size(tot)),
                  "Des octets ne correspondent pas a une structure KLV valide : corruption probable.")
    if not s["truncated"] and not s["junk"]:
        rep.check(OK, "Structure", "Parcours KLV complet : %d elements, aucun octet illisible, aucune troncature" % s["klv_count"])

    # essence : comptage par piste
    ess = s["essence"]
    rows = []
    for tid, e in sorted(ess.items()):
        rows.append([tid, e["item"], e["count"], human_size(e["bytes"]), e["min"], e["max"]])
    rep.tables["Essence MXF (elements par piste)"] = (["Piste (item/count/type/num)", "Type", "Elements", "Volume", "Min (o)", "Max (o)"], rows)
    pics = [(t, e) for t, e in ess.items() if e["item"] == "Image"]
    snds = [(t, e) for t, e in ess.items() if e["item"] == "Son"]
    s["pic_count"] = sum(e["count"] for _, e in pics) if pics else 0
    if pics and snds:
        counts = {t: e["count"] for t, e in pics + snds}
        if len(set(counts.values())) == 1:
            rep.check(OK, "Essence", "Image et son : meme nombre d'elements sur toutes les pistes (%d)" % s["pic_count"])
        else:
            rep.check(FAIL, "Essence", "Nombre d'elements different entre pistes",
                      "; ".join("%s=%d" % kv for kv in counts.items()))
            # localisation par content package
            pk = s["packages"]
            if pk:
                from collections import Counter
                modal = Counter(frozenset(p["tracks"]) for p in pk).most_common(1)[0][0]
                shown = 0
                for i, p in enumerate(pk):
                    miss = modal - p["tracks"]
                    if miss and shown < 200:
                        shown += 1
                        rep.issue("Essence", "Content package #%d : piste(s) absente(s) %s" % (i, ", ".join(sorted(miss))),
                                  time_s=i / fps, offset=p["offset"])
    elif pics:
        rep.check(OK, "Essence", "%d elements image" % s["pic_count"])
    # index
    segs = s["index"]
    if segs:
        valid = sorted([x for x in segs if x[0] is not None])
        total = sum(x[1] for x in valid)
        if total > 0:
            gaps = 0
            for a, b in zip(valid, valid[1:]):
                if b[0] != a[0] + a[1]:
                    gaps += 1
                    rep.issue("Index", "Trou/chevauchement d'index entre les positions %d et %d" % (a[0] + a[1], b[0]), offset=b[2])
            if gaps:
                rep.check(FAIL, "Index", "%d trou(s) ou chevauchement(s) dans la table d'index" % gaps)
            if s["pic_count"] and total != s["pic_count"]:
                rep.check(FAIL, "Index", "Index : %d unites d'edition, essence : %d images" % (total, s["pic_count"]),
                          "La table d'index ne couvre pas exactement les images presentes : images manquantes ou index errone.")
                rep.issue("Index", "Index (%d) != nombre d'images (%d)" % (total, s["pic_count"]))
            elif not gaps:
                rep.check(OK, "Index", "Index continu : %d segments couvrant %d unites d'edition" % (len(segs), total))
        else:
            rep.check(INFO, "Index", "%d segment(s) d'index (CBR ou duree non lisible), couverture non verifiee" % len(segs))
    else:
        rep.check(WARN, "Index", "Aucune table d'index trouvee",
                  "Sans index, le positionnement dans le fichier est lent voire impossible dans certains outils.")
    # tableau partitions
    prow = [[p["n"], p["kind"], PART_STATUS.get(p["status"], p["status"]), p["offset"], "%d.%d" % (p["major"], p["minor"]),
             p["body_sid"], p["idx_sid"]] for p in parts]
    rep.tables["Partitions"] = (["#", "Type", "Etat", "Offset", "Version", "BodySID", "IndexSID"], prow)


# ------------------------------------------------------------- analyse flux
def analyze_streams(path, ffprobe, rep, progress, start_tc, fps_hint):
    r = run([ffprobe, "-v", "error", "-show_format", "-show_streams", "-of", "json", path])
    if r.returncode != 0 or not r.stdout.strip():
        rep.check(FAIL, "Lecture", "ffprobe n'arrive pas a ouvrir le fichier", r.stderr.strip()[:2000])
        rep.issue("Lecture", "ffprobe : " + r.stderr.strip()[:300])
        return None
    meta = json.loads(r.stdout)
    fmt, streams = meta.get("format", {}), meta.get("streams", [])
    rep.info["format"] = fmt.get("format_long_name", "")
    rep.info["duration"] = float(fmt.get("duration", 0) or 0)
    vids = [s for s in streams if s["codec_type"] == "video"]
    auds = [s for s in streams if s["codec_type"] == "audio"]
    rows = []
    for s in streams:
        if s["codec_type"] == "video":
            d = "%s %sx%s %s fps %s" % (s.get("codec_name"), s.get("width"), s.get("height"), s.get("r_frame_rate"), s.get("field_order", ""))
        elif s["codec_type"] == "audio":
            d = "%s %s Hz %s canal(aux) %s bits" % (s.get("codec_name"), s.get("sample_rate"), s.get("channels"), s.get("bits_per_sample", ""))
        else:
            d = s.get("codec_name", "")
        rows.append([s["index"], s["codec_type"], d, s.get("duration", ""), s.get("tags", {}).get("timecode", "")])
    rep.tables["Flux (ffprobe)"] = (["#", "Type", "Description", "Duree (s)", "Timecode"], rows)
    if not vids:
        rep.check(FAIL, "Flux", "Aucun flux video detecte")
        return meta
    v = vids[0]
    fps = fps_of(v.get("r_frame_rate", "25/1"))
    tc = None
    for src in [v.get("tags", {}), fmt.get("tags", {})] + [s.get("tags", {}) for s in streams]:
        if "timecode" in src:
            tc = src["timecode"]
            break
    startf, drop = (tc_to_frames(tc, fps) if tc else (0, False))
    rep.info.update(video="%s %sx%s %s fps %s" % (v.get("codec_name"), v.get("width"), v.get("height"), v.get("r_frame_rate"), v.get("field_order", "")),
                    audio_streams=len(auds), start_timecode=tc or "(non trouve, 00:00:00:00 suppose)")
    if tc:
        rep.check(INFO, "Timecode", "Timecode de depart : %s" % tc)
    else:
        rep.check(INFO, "Timecode", "Aucun timecode de depart lisible par ffprobe (00:00:00:00 suppose pour le rapport)")

    progress("   lecture des paquets video/audio...")
    r = run([ffprobe, "-v", "error", "-show_entries", "packet=stream_index,pts_time,dts_time,duration_time,size,flags",
             "-of", "json", path])
    if r.returncode != 0:
        rep.check(FAIL, "Paquets", "Lecture des paquets impossible", r.stderr.strip()[:2000])
        return meta
    pk = json.loads(r.stdout).get("packets", [])
    byst = {}
    for p in pk:
        byst.setdefault(p["stream_index"], []).append(p)

    def tcat(t):
        return frames_to_tc(round(t * fps) + startf, fps, drop)

    # --- video
    vp = byst.get(v["index"], [])
    n = len(vp)
    period = 1.0 / fps
    pts = sorted(float(p["pts_time"]) for p in vp if "pts_time" in p)
    rep.info["video_packets"] = n
    rep.info["fps"] = fps
    missing_total = dup = 0
    for a, b in zip(pts, pts[1:]):
        d = b - a
        if d > period * 1.5:
            miss = int(round(d / period)) - 1
            missing_total += miss
            rep.issue("Video", "%d image(s) manquante(s) entre %s et %s" % (miss, human_time(a), human_time(b)),
                      time_s=a + period, tc=tcat(a + period))
        elif d < period * 0.5:
            dup += 1
            rep.issue("Video", "Horodatage en double / images trop rapprochees a %s" % human_time(b), time_s=b, tc=tcat(b))
    if missing_total:
        rep.check(FAIL, "Video", "%d image(s) manquante(s) detectee(s) (trous de PTS)" % missing_total,
                  "La continuite temporelle video est rompue. Les positions exactes (timecode) sont dans la liste des problemes.")
    if dup:
        rep.check(FAIL, "Video", "%d horodatage(s) en double" % dup)
    if not missing_total and not dup:
        rep.check(OK, "Video", "Continuite video parfaite : %d images, pas de trou de PTS, pas de doublon" % n)
    dts = [float(p["dts_time"]) for p in vp if "dts_time" in p]
    nm = sum(1 for a, b in zip(dts, dts[1:]) if b <= a)
    if nm:
        rep.check(WARN, "Video", "%d DTS non strictement croissants" % nm)
    dur = float(v.get("duration", 0) or rep.info["duration"] or 0)
    expected = dur * fps
    if dur and abs(expected - n) > 0.5:
        rep.check(WARN, "Video", "Nombre d'images (%d) different de duree x fps (%.1f)" % (n, expected))
    elif dur:
        rep.check(OK, "Video", "Nombre d'images (%d) coherent avec la duree declaree (%.3f s)" % (n, dur))
    zero = [p for p in vp if int(p.get("size", 1)) == 0]
    sizes = [int(p["size"]) for p in vp if int(p.get("size", 0)) > 0]
    if zero:
        rep.check(FAIL, "Video", "%d paquet(s) video de taille 0" % len(zero))
    if len(sizes) > 20:
        med = statistics.median(sizes)
        small = [p for p in vp if 0 < int(p["size"]) < med * 0.05]
        if small:
            rep.check(INFO, "Video", "%d image(s) anormalement petite(s) (< 5 %% de la taille mediane)" % len(small),
                      "Le plus souvent des images noires/unies tres compressees (debut, fondu). A verifier visuellement aux timecodes listes ; "
                      "ce n'est une erreur que si le decodage signale aussi un probleme.")
            for p in small[:30]:
                t = float(p.get("pts_time", 0))
                rep.issue("Video", "Image anormalement petite (%s o, mediane %d o)" % (p["size"], med), time_s=t, tc=tcat(t))
    corrupt = [p for p in vp if "C" in p.get("flags", "")]
    if corrupt:
        rep.check(FAIL, "Video", "%d paquet(s) marque(s) corrompu(s) par le demuxer" % len(corrupt))
        for p in corrupt[:50]:
            t = float(p.get("pts_time", 0))
            rep.issue("Video", "Paquet corrompu", time_s=t, tc=tcat(t))

    # --- audio
    vdur = pts[-1] + period - pts[0] if pts else 0
    for s in auds:
        ap = sorted((float(p["pts_time"]), float(p.get("duration_time", 0) or 0)) for p in byst.get(s["index"], []) if "pts_time" in p)
        gaps = 0
        for (a, da), (b, _) in zip(ap, ap[1:]):
            if abs(b - (a + da)) > 0.001 and da > 0:
                gaps += 1
                kind = "trou" if b > a + da else "chevauchement"
                if gaps <= 20:
                    rep.issue("Audio", "Piste audio #%d : %s de %.1f ms a %s" % (s["index"], kind, abs(b - a - da) * 1000, human_time(a + da)),
                              time_s=a + da, tc=tcat(a + da))
        ad = (ap[-1][0] + ap[-1][1] - ap[0][0]) if ap else 0
        if gaps:
            rep.check(FAIL, "Audio", "Piste audio #%d : %d discontinuite(s) de paquets" % (s["index"], gaps))
        elif abs(ad - vdur) > period * 1.01 and vdur:
            rep.check(WARN, "Audio", "Piste audio #%d : duree %.3f s != video %.3f s" % (s["index"], ad, vdur))
        else:
            rep.check(OK, "Audio", "Piste audio #%d : continue, %d paquets, duree alignee sur la video" % (s["index"], len(ap)))
    return dict(fps=fps, start=startf, drop=drop, video_packets=n)


# ------------------------------------------------------------------ decodage
def decode_test(path, ffmpeg, rep, progress, fps, start, drop, vpackets):
    progress("   decodage complet (peut etre long)...")
    r = run([ffmpeg, "-v", "warning", "-nostats", "-progress", "pipe:1", "-i", path, "-map", "0", "-f", "null", "-"])
    frames = None
    for line in r.stdout.splitlines():
        if line.startswith("frame="):
            try:
                frames = int(line.split("=")[1])
            except ValueError:
                pass
    errs, benign = {}, 0
    for line in r.stderr.splitlines():
        line = line.strip()
        if not line:
            continue
        if "Guessed Channel Layout" in line:
            benign += 1
            continue
        errs[line] = errs.get(line, 0) + 1
    if benign:
        rep.check(INFO, "Decodage", "%d message(s) benin(s) ignore(s) (disposition des canaux audio devinee : mono)" % benign)
    if r.returncode != 0:
        rep.check(FAIL, "Decodage", "ffmpeg a echoue (code %d)" % r.returncode)
    if errs:
        total = sum(errs.values())
        rep.check(FAIL, "Decodage", "%d message(s) d'erreur/avertissement au decodage" % total,
                  "Voir la liste des problemes. Cela indique des donnees corrompues ou non conformes.")
        for line, c in list(errs.items())[:60]:
            rep.issue("Decodage", "%s%s" % (line, " (x%d)" % c if c > 1 else ""))
    elif r.returncode == 0:
        rep.check(OK, "Decodage", "Decodage complet de toutes les pistes sans aucune erreur")
    if frames is not None and vpackets:
        if frames != vpackets:
            rep.check(FAIL, "Decodage", "Images decodees (%d) != paquets video (%d)" % (frames, vpackets),
                      "Des images n'ont pas pu etre decodees.")
            rep.issue("Decodage", "%d image(s) en moins apres decodage" % (vpackets - frames))
        else:
            rep.check(OK, "Decodage", "Toutes les images sont decodees (%d / %d)" % (frames, vpackets))


# -------------------------------------------------------------------- rapport
CSS = """body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#1c2733}
.w{max-width:1000px;margin:0 auto;padding:24px 16px}h1{margin:0 0 4px}h2{margin-top:32px;border-bottom:2px solid #d6dde4;padding-bottom:4px}
.sub{color:#5b6b7a;font-size:14px}.banner{border-radius:10px;padding:18px 22px;margin:20px 0;color:#fff;font-size:20px;font-weight:600}
.banner small{display:block;font-weight:400;font-size:14px;margin-top:4px}.OK{background:#1e8e4e}.WARN{background:#c77700}.FAIL{background:#c62828}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;margin:8px 0}th,td{border:1px solid #d6dde4;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#e8edf2}.tag{display:inline-block;min-width:44px;text-align:center;border-radius:4px;color:#fff;font-size:11px;font-weight:700;padding:2px 6px}
.tag.INFO{background:#5b7a99}.det{color:#5b6b7a;font-size:12px;margin-top:2px}code{background:#e8edf2;padding:1px 4px;border-radius:3px}
.cards{display:flex;flex-wrap:wrap;gap:10px}.card{background:#fff;border:1px solid #d6dde4;border-radius:8px;padding:10px 14px;min-width:150px}
.card b{display:block;font-size:20px}.foot{color:#7a8794;font-size:12px;margin-top:30px}"""


def render_html(rep, meta, path):
    e = html.escape
    v = rep.verdict()
    text = {OK: ("FICHIER INTEGRE", "Aucune anomalie bloquante detectee."),
            WARN: ("INTEGRE AVEC RESERVES", "Aucune corruption averee, mais des points meritent attention (voir ci-dessous)."),
            FAIL: ("ANOMALIES DETECTEES", "Le fichier presente des problemes d'integrite. Detail et localisation ci-dessous.")}[v]
    nf = sum(1 for c in rep.checks if c["level"] == FAIL)
    nw = sum(1 for c in rep.checks if c["level"] == WARN)
    o = ["<!doctype html><html lang='fr'><head><meta charset='utf-8'><title>Rapport MXF - %s</title><style>%s</style></head><body><div class='w'>" % (e(meta["file"]), CSS)]
    o.append("<h1>Rapport d'integrite MXF</h1><div class='sub'>%s</div>" % e(meta["file"]))
    o.append("<div class='banner %s'>%s<small>%s %d erreur(s), %d avertissement(s).</small></div>" % (v, text[0], e(text[1]), nf, nw))
    cards = [("Taille", meta["size"]), ("Duree", rep.info.get("duration_h", "")), ("Video", rep.info.get("video", "")),
             ("Images", rep.info.get("video_packets", "")), ("Pistes audio", rep.info.get("audio_streams", "")),
             ("Timecode debut", rep.info.get("start_timecode", ""))]
    o.append("<div class='cards'>%s</div>" % "".join("<div class='card'>%s<b>%s</b></div>" % (e(k), e(str(x))) for k, x in cards if x != ""))
    o.append("<h2>Resultat des controles</h2><table><tr><th>Statut</th><th>Categorie</th><th>Controle</th></tr>")
    order = {FAIL: 0, WARN: 1, INFO: 2, OK: 3}
    for c in sorted(rep.checks, key=lambda c: order[c["level"]]):
        d = "<div class='det'>%s</div>" % e(c["detail"]) if c["detail"] else ""
        o.append("<tr><td><span class='tag %s'>%s</span></td><td>%s</td><td>%s%s</td></tr>" % (c["level"], c["level"], e(c["category"]), e(c["title"]), d))
    o.append("</table>")
    o.append("<h2>Liste des problemes localises (%d)</h2>" % len(rep.issues))
    if rep.issues:
        o.append("<table><tr><th>Categorie</th><th>Temps</th><th>Timecode</th><th>Offset fichier</th><th>Description</th></tr>")
        for i in rep.issues[:1000]:
            o.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                e(i["category"]), human_time(i["time"]) if i["time"] is not None else "", e(i["timecode"] or ""),
                i["offset"] if i["offset"] is not None else "", e(i["message"])))
        if len(rep.issues) > 1000:
            o.append("<tr><td colspan=5>... %d autres dans le JSON</td></tr>" % (len(rep.issues) - 1000))
        o.append("</table>")
    else:
        o.append("<p>Aucun probleme.</p>")
    for title, (hdr, rows) in rep.tables.items():
        o.append("<h2>%s</h2><table><tr>%s</tr>" % (e(title), "".join("<th>%s</th>" % e(h) for h in hdr)))
        for r in rows[:300]:
            o.append("<tr>%s</tr>" % "".join("<td>%s</td>" % e(str(x)) for x in r))
        o.append("</table>")
    o.append("<h2>Identification du fichier</h2><table>")
    for k in ("file", "size_bytes", "sha256", "analyzed_at", "tool"):
        if k in meta:
            o.append("<tr><th>%s</th><td><code>%s</code></td></tr>" % (e(k), e(str(meta[k]))))
    o.append("</table><div class='foot'>Genere par AdrusMxfAnalyzer %s. Lecture des offsets : en octets depuis le debut de la header partition.</div></div></body></html>" % VERSION)
    return "".join(o)


def sha256(path, progress):
    h = hashlib.sha256()
    size = os.path.getsize(path)
    done, last = 0, time.time()
    with open(path, "rb") as f:
        while True:
            b = f.read(8 << 20)
            if not b:
                break
            h.update(b)
            done += len(b)
            if time.time() - last > 2:
                progress("   sha256 : %d%%" % (done * 100 // size))
                last = time.time()
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description="AdrusMxfAnalyzer - controle d'integrite MXF")
    ap.add_argument("file")
    ap.add_argument("-o", "--output", help="dossier de sortie (defaut : a cote du fichier)")
    ap.add_argument("--no-decode", action="store_true", help="saute le decodage complet (plus rapide)")
    ap.add_argument("--no-hash", action="store_true", help="saute le calcul SHA-256")
    ap.add_argument("--open", action="store_true", help="ouvre le rapport HTML a la fin")
    ap.add_argument("--tools-dir", help="dossier contenant ffmpeg et ffprobe")
    a = ap.parse_args()
    if not os.path.isfile(a.file):
        sys.exit("Fichier introuvable : %s" % a.file)
    ffprobe, ffmpeg = find_tool("ffprobe", a.tools_dir), find_tool("ffmpeg", a.tools_dir)
    if not ffprobe or not ffmpeg:
        sys.exit("ffmpeg/ffprobe introuvables dans le PATH (voir README, option --tools-dir).")
    progress = lambda m: print(m, flush=True)
    rep = Report()
    t0 = time.time()
    size = os.path.getsize(a.file)
    print("AdrusMxfAnalyzer %s - %s (%s)" % (VERSION, os.path.basename(a.file), human_size(size)))

    progress("[1/4] Flux et continuite (ffprobe)")
    st = analyze_streams(a.file, ffprobe, rep, progress, None, 25)
    fps = st["fps"] if isinstance(st, dict) and "fps" in st else 25.0
    rep.info["duration_h"] = human_time(rep.info.get("duration", 0))
    progress("[2/4] Structure MXF (partitions, essence, index)")
    s = analyze_structure(a.file, rep, progress)
    if s:
        evaluate_structure(s, rep, fps)
        vp = rep.info.get("video_packets")
        if vp and s.get("pic_count") and vp != s["pic_count"]:
            rep.check(FAIL, "Essence", "Images dans l'essence MXF (%d) != images vues par ffprobe (%d)" % (s["pic_count"], vp))
    if not a.no_decode and isinstance(st, dict) and "fps" in st:
        progress("[3/4] Decodage complet")
        decode_test(a.file, ffmpeg, rep, progress, fps, st["start"], st["drop"], st["video_packets"])
    else:
        progress("[3/4] Decodage saute")
    digest = None if a.no_hash else sha256(a.file, progress)
    meta = dict(file=os.path.basename(a.file), size="%s" % human_size(size), size_bytes=size, sha256=digest or "(non calcule)",
                analyzed_at=datetime.datetime.now().isoformat(timespec="seconds"), tool="AdrusMxfAnalyzer %s" % VERSION)
    out = a.output or os.path.dirname(os.path.abspath(a.file))
    os.makedirs(out, exist_ok=True)
    base = os.path.join(out, os.path.splitext(os.path.basename(a.file))[0][:80] + "_rapport")
    progress("[4/4] Ecriture du rapport")
    with open(base + ".html", "w", encoding="utf-8") as f:
        f.write(render_html(rep, meta, a.file))
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(dict(meta=meta, verdict=rep.verdict(), info=rep.info, checks=rep.checks, issues=rep.issues,
                       tables={k: dict(headers=h, rows=r) for k, (h, r) in rep.tables.items()}), f, indent=1, ensure_ascii=False, default=str)
    v = rep.verdict()
    print("\n=== %s === %d erreur(s), %d avertissement(s), %d probleme(s) localise(s) en %.0f s" % (
        {OK: "INTEGRE", WARN: "INTEGRE AVEC RESERVES", FAIL: "ANOMALIES"}[v],
        sum(c["level"] == FAIL for c in rep.checks), sum(c["level"] == WARN for c in rep.checks), len(rep.issues), time.time() - t0))
    for c in rep.checks:
        if c["level"] in (FAIL, WARN):
            print("  [%s] %s : %s" % (c["level"], c["category"], c["title"]))
    print("Rapport : %s.html" % base)
    if a.open:
        try:
            os.startfile(base + ".html")
        except AttributeError:
            import webbrowser
            webbrowser.open("file://" + os.path.abspath(base + ".html"))
    sys.exit({OK: 0, WARN: 1, FAIL: 2}[v])


if __name__ == "__main__":
    main()
