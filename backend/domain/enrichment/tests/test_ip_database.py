"""Tests de ip_database. Todos los datos son inventados: no se usa ninguna base real."""
import ast
import subprocess
import sys
from pathlib import Path

import pytest

from backend.domain.enrichment import ip_database as db_mod
from backend.domain.enrichment.ip_database import IpDatabaseError, IpInfo, is_public, load_database, lookup

ROOT = Path(__file__).resolve().parents[4]

IPTOASN = (
    "1.0.0.0\t1.0.0.255\t64500\tUS\tEjemplo Uno\n"
    "1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n"
    "8.8.8.0\t8.8.8.255\t64501\tAR\tEjemplo, Dos\n"
    "2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t64502\tDE\tEjemplo Seis\n"
)
# Una base que "cubre todo": aun así lo interno no puede recibir datos
TODO = "0.0.0.0\t255.255.255.255\t64500\tUS\tTodo\n::\tffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\t64500\tUS\tTodo\n"


def _db(tmp_path, text, name="base.tsv"):
    path = tmp_path / name
    path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return load_database(path)


@pytest.mark.parametrize("path", [None, ""])
def test_cargar_sin_archivo_deja_la_funcion_apagada(path):
    assert load_database(path) is None
    assert lookup(None, "8.8.8.8") is None


def test_cargar_formato_iptoasn_devuelve_asn_pais_y_organizacion(tmp_path):
    db = _db(tmp_path, IPTOASN)

    assert lookup(db, "8.8.8.8") == IpInfo(64501, "AR", "Ejemplo, Dos")
    assert lookup(db, "2606:4700::1111") == IpInfo(64502, "DE", "Ejemplo Seis")


@pytest.mark.parametrize("ip", ["1.0.0.0", "1.0.0.255"])
def test_buscar_en_los_bordes_del_rango_lo_encuentra(tmp_path, ip):
    assert lookup(_db(tmp_path, IPTOASN), ip).asn == 64500


@pytest.mark.parametrize("ip", ["1.0.2.1", "4.4.4.4", "9.0.0.0", "2a00::1", "no-es-ip", "", None])
def test_buscar_fuera_de_rango_sin_enrutar_o_invalida_no_devuelve_nada(tmp_path, ip):
    assert lookup(_db(tmp_path, IPTOASN), ip) is None


def test_cargar_csv_dbip_de_asn_devuelve_datos_sin_pais(tmp_path):
    db = _db(tmp_path, '8.8.8.0,8.8.8.255,64501,"Ejemplo, Dos"\r\n', "asn.csv")

    assert lookup(db, "8.8.8.8") == IpInfo(64501, None, "Ejemplo, Dos")


@pytest.mark.parametrize("text", ["8.8.8.0,8.8.8.255,AR\n", "8.8.8.0\t8.8.8.255\tAR\n", "\ufeff8.8.8.0,8.8.8.255,AR\n"])
def test_cargar_formato_solo_pais_devuelve_datos_sin_asn(tmp_path, text):
    assert lookup(_db(tmp_path, text), "8.8.8.8") == IpInfo(None, "AR", None)


def test_buscar_pais_zz_lo_trata_como_desconocido(tmp_path):
    assert lookup(_db(tmp_path, "8.8.8.0,8.8.8.255,ZZ\n"), "8.8.8.8") is None


@pytest.mark.parametrize("ip", [
    "10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.1.2.3",
    "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1", "192.0.0.9", "192.88.99.1", "192.31.196.1",
    "192.52.193.1", "192.175.48.1", "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255",
    "::", "::1", "::10.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::1", "100::1", "2001::1",
    "2001:2::1", "2001:db8::1", "2002:a00:1::1", "2620:4f:8000::1", "3fff::1", "4000::1", "5f00::1",
    "fc00::1", "fd12::1", "fe80::1", "fe80::1%eth0", "fec0::1", "ff02::1", "ff0e::1",
])
def test_buscar_ip_interna_reservada_o_de_documentacion_no_devuelve_nada(tmp_path, ip):
    assert not is_public(ip)
    assert lookup(_db(tmp_path, TODO), ip) is None


@pytest.mark.parametrize("ip", ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700::1111"])
def test_buscar_ip_publica_devuelve_datos(tmp_path, ip):
    assert is_public(ip)
    assert lookup(_db(tmp_path, TODO), ip).asn == 64500


@pytest.mark.parametrize("text,motivo", [
    ("", "no tiene rangos"),
    ("8.8.8.0\t8.8.8.255\n", "columnas"),
    ("8.8.8.0,8.8.8.255,1,AR,x,y\n", "columnas"),
    ("8.8.8.0,8.8.8.255,AR\n9.0.0.0,9.0.0.1,64500,x\n", "línea 2: columnas"),
    ("hola,8.8.8.255,AR\n", "dirección"),
    ("8.8.8.0,2606:4700::,AR\n", "familia"),
    ("8.8.8.9,8.8.8.0,AR\n", "invertido"),
    ("9.0.0.0,9.0.0.9,AR\n8.0.0.0,8.0.0.9,AR\n", "orden"),
    ("9.0.0.0,9.0.0.9,AR\n9.0.0.9,9.0.0.20,AR\n", "orden"),
    ("8.8.8.0,8.8.8.255,Argentina\n", "país"),
    ("8.8.8.0,8.8.8.255,-1,x\n", "ASN"),
    ("8.8.8.0,8.8.8.255,4294967296,x\n", "ASN"),
    ("8.8.8.0,8.8.8.255,\u00b2,x\n", "ASN"),
    ('8.8.8.0,8.8.8.255,1,"sin cerrar\n', "CSV"),
    (b"8.8.8.0,8.8.8.255,\xff\xfe\n", "UTF-8"),
    (b"8.8.8.0,8.8.8.255,AR\x00\n", "país|CSV"),
    (b"\x1f\x8b\x08\x00binario\n", "UTF-8"),
])
def test_cargar_archivo_mal_formado_lo_rechaza_entero(tmp_path, text, motivo):
    with pytest.raises(IpDatabaseError, match=motivo):
        _db(tmp_path, text)


def test_cargar_archivo_ajeno_no_repite_su_contenido_en_el_error(tmp_path):
    with pytest.raises(IpDatabaseError) as error:
        _db(tmp_path, "CLAVE=supersecreta,x,y\n")

    assert "supersecreta" not in str(error.value)


def test_cargar_organizacion_hostil_la_limpia_y_recorta(tmp_path):
    org = "<b>\x1b[31m\u202eX\x7f" + "a" * 500

    info = lookup(_db(tmp_path, f"8.8.8.0\t8.8.8.255\t1\tAR\t{org}\n"), "8.8.8.8")

    assert info.org.startswith("<b>[31mXaaa")  # el escapado es de quien muestra; aquí controles y tope
    assert len(info.org) == db_mod.MAX_ORG_CHARS == 120


@pytest.mark.parametrize("tope,valor,motivo", [
    ("MAX_FILE_BYTES", 30, "grande"), ("MAX_ROWS", 1, "filas"),
    ("MAX_LINE_BYTES", 18, "línea 1: demasiado larga"), ("MAX_RECORDS", 1, "distintas"),
])
def test_cargar_sobre_un_tope_rechaza_el_archivo(tmp_path, monkeypatch, tope, valor, motivo):
    monkeypatch.setattr(db_mod, tope, valor)

    with pytest.raises(IpDatabaseError, match=motivo):
        _db(tmp_path, "8.0.0.0,8.0.0.9,AR\n9.0.0.0,9.0.0.9,US\n")


def test_cargar_archivo_que_crece_tras_medirlo_respeta_el_tope(tmp_path, monkeypatch):
    path = tmp_path / "b.csv"
    path.write_bytes(b"8.0.0.0,8.0.0.9,AR\n9.0.0.0,9.0.0.9,US\n")
    monkeypatch.setattr(db_mod, "MAX_FILE_BYTES", 30)
    monkeypatch.setattr(db_mod, "_size", lambda p: 1)  # lo medido ya no vale al leer

    with pytest.raises(IpDatabaseError, match="grande"):
        load_database(path)


@pytest.mark.parametrize("path", [r"\\servidor\recurso\base.tsv", "//servidor/recurso/base.tsv", r"\\?\UNC\s\r\b.tsv"])
def test_cargar_ruta_de_red_la_rechaza_sin_tocar_el_sistema_de_archivos(monkeypatch, path):
    def _prohibido(*a, **k):
        raise AssertionError("tocó la ruta de red")

    monkeypatch.setattr(db_mod, "require_regular_file", _prohibido)

    with pytest.raises(IpDatabaseError, match="de red"):
        load_database(path)


def test_cargar_ruta_inexistente_o_carpeta_falla(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_database(tmp_path / "no.tsv")
    with pytest.raises(IsADirectoryError):
        load_database(tmp_path)


_SIN_RED = r"""
import sys
vistos = []
def hook(evento, args):
    if evento.startswith(("socket.", "urllib.", "http.", "ftplib.", "smtplib.", "ssl.", "subprocess.", "os.system", "winreg.")):
        vistos.append(evento)
        raise RuntimeError("red prohibida: " + evento)
sys.addaudithook(hook)
from backend.domain.enrichment.ip_database import load_database, lookup
db = load_database(sys.argv[1])
res = [lookup(db, ip) for ip in ("8.8.8.8", "10.0.0.1", "192.168.1.77", "fd12::1", "2606:4700::1111")]
assert [r is not None for r in res] == [True, False, False, False, True], res
assert not vistos, vistos
import socket  # control positivo: el gancho sí ve la red
try:
    socket.getaddrinfo("localhost", 80)
except RuntimeError:
    print("OK")
"""


def test_cargar_y_buscar_no_abre_red_ni_lanza_procesos(tmp_path):
    path = tmp_path / "todo.tsv"
    path.write_text(TODO, encoding="utf-8")

    run = subprocess.run([sys.executable, "-c", _SIN_RED, str(path)], cwd=ROOT, capture_output=True, text=True,
                         timeout=60)

    assert run.stdout.strip() == "OK", run.stderr


def test_modulo_no_importa_nada_capaz_de_sacar_datos():
    tree = ast.parse(Path(db_mod.__file__).read_text(encoding="utf-8"))
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}

    assert names <= {"__future__", "array", "bisect", "csv", "dataclasses", "ipaddress", "pathlib", "typing",
                     "unicodedata", "backend.domain.files"}
    assert "ipaddress" in names  # el test mira el módulo real, no un esqueleto


def test_buscar_no_escribe_archivos(tmp_path):
    db = _db(tmp_path, TODO)
    antes = {p: p.stat().st_mtime_ns for p in tmp_path.iterdir()}

    lookup(db, "10.0.0.1")
    lookup(db, "8.8.8.8")

    assert {p: p.stat().st_mtime_ns for p in tmp_path.iterdir()} == antes


def test_load_database_ruta_que_normaliza_a_nt_se_rechaza_sin_tocar_el_disco(monkeypatch):
    seen = []
    monkeypatch.setattr(db_mod, "require_regular_file", lambda *a: seen.append(a))

    with pytest.raises(IpDatabaseError, match="rutas de red"):
        load_database(r"\x\..\??\UNC\servidor-doble.invalid\x\db.csv")

    assert seen == []
