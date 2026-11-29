"""SMB2: lecturas y escrituras reensambladas por offset."""
import hashlib
import struct

import pytest

from backend.domain.artifacts.extract import extract_artifacts
from backend.domain.artifacts.tests import helpers as h
from backend.domain.artifacts.tests.helpers import Smb, only

BODY = b"MZ" + bytes(range(256)) * 12
HALF = len(BODY) // 2
SHA = hashlib.sha256(BODY).hexdigest()


def download(k=None):
    k = k or Smb()
    return k.syn() + k.open(1, eof=len(BODY)) + k.read(2, HALF, BODY[HALF:]) + k.read(3, 0, BODY[:HALF]) + k.close()


def upload(k, chunks, **close):
    pk = k.syn() + k.open(1, eof=0, action=2)
    for mid, (off, data) in enumerate(chunks, 2):
        pk += k.write(mid, off, data)
    return pk + k.close(**close)


def _incomplete(packets, issue):
    a = only(packets)
    assert not a.complete and a.sha256 is None and a.content is None
    assert issue in a.issues, a.issues
    return a


def test_smb_lectura_en_desorden_da_sha256():
    a = only(download())
    assert (a.protocol, a.direction, a.name, a.safe_name) == ("SMB2", "descarga", "docs\\a.bin", "a.bin")
    assert (a.size, a.expected_size, a.complete, a.sha256) == (len(BODY), len(BODY), True, SHA)
    assert a.content == BODY and (a.client_ip, a.server_ip, a.server_port) == (h.C, h.S, 445)


def test_smb_escritura_completa_da_sha256():
    a = only(upload(Smb(), [(0, BODY[:HALF]), (HALF, BODY[HALF:])], eof=len(BODY)))
    assert (a.direction, a.complete, a.sha256) == ("subida", True, SHA)


def test_smb_mensaje_partido_y_reordenado_se_reensambla():
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY)) + [k.c(h.read_req(2, 0, len(BODY)))]
    blob = h.nbss(h.read_rsp(2, BODY))
    parts = [k.send("s", blob[i:i + 100]) for i in range(0, len(blob), 100)]
    parts[3], parts[4] = parts[4], parts[3]
    assert only(pk + parts + k.close()).sha256 == SHA


def test_smb_lectura_parcial_marca_huecos():
    k = Smb()
    a = _incomplete(k.syn() + k.open(1, eof=len(BODY)) + k.read(2, HALF, BODY[HALF:]) + k.close(), "huecos")
    assert (a.size, a.expected_size) == (len(BODY) - HALF, len(BODY))


def test_smb_offset_enorme_queda_en_tope():
    _incomplete(upload(Smb(), [(2**62, b"x" * 10)]), "tope_de_bytes")


def test_smb_solape_con_distinto_contenido():
    _incomplete(upload(Smb(), [(0, b"a" * 10), (5, b"b" * 10)]), "solape_distinto")


def test_smb_subida_sin_close_no_se_da_por_terminada():
    k = Smb()
    _incomplete(k.syn() + k.open(1, action=2) + k.write(2, 0, BODY), "sin_cierre")


def test_smb_escritura_sin_respuesta():
    k = Smb()
    pk = k.syn() + k.open(1, action=2) + k.write(2, 0, b"a" * 10) + [k.c(h.write_req(3, 10, b"b"))] + k.close()
    _incomplete(pk, "escritura_sin_confirmar")


def test_smb_escritura_fallida_invalida_el_archivo():
    k = Smb()
    pk = k.syn() + k.open(1, action=2) + k.write(2, 0, b"a" * 10)
    pk += [k.c(h.write_req(3, 10, b"b")), k.s(h.write_rsp(3, 0, status=0xC000007F))] + k.close()
    _incomplete(pk, "escritura_fallida")


@pytest.mark.parametrize("eof", [11, 9])
def test_smb_tamano_final_distinto_al_escrito(eof):
    _incomplete(upload(Smb(), [(0, b"a" * 10)], eof=eof), "tamano_inconsistente")


def test_smb_set_end_of_file_mayor_que_lo_escrito_marca_huecos():
    k = Smb()
    pk = k.syn() + k.open(1, action=2) + [k.c(h.set_eof_req(2, 100)), k.s(h.set_eof_rsp(2))]
    _incomplete(pk + k.write(3, 0, b"a" * 10) + k.close(), "huecos")


def test_smb_modificar_parte_de_un_archivo_existente_queda_incompleto():
    k = Smb()
    _incomplete(k.syn() + k.open(1, eof=100, action=1) + k.write(2, 0, b"a" * 10) + k.close(), "huecos")


def test_smb_segmento_perdido_marca_hueco_en_la_captura():
    packets = [p for p in download() if BODY[HALF:HALF + 20] not in p.data[:200]]
    _incomplete(packets, "hueco_en_la_captura")


def test_smb_peticion_de_escritura_perdida_no_da_hash():
    k = Smb()
    pk = k.syn() + k.open(1, action=2) + k.write(2, 0, b"a" * 10)
    lost = k.write(3, 0, b"b" * 10)
    _incomplete(pk + [lost[1]] + k.close(), "hueco_en_la_captura")


def test_smb_lectura_sin_apertura_vista():
    k = Smb()
    assert _incomplete(k.syn() + k.read(2, 0, BODY), "sin_apertura").name == ""


def test_smb_mismo_identificador_por_otra_conexion_no_es_fiel():
    a, b = Smb(42000), Smb(42001)
    pk = a.syn() + b.syn() + a.open(1, action=2) + a.write(2, 0, b"a" * 10) + b.write(5, 10, b"b") + a.close()
    found = extract_artifacts(pk).artifacts
    assert not any(x.complete for x in found)
    assert any("multicanal" in x.issues for x in found)


def test_smb_lectura_y_escritura_en_el_mismo_handle_no_da_hash():
    k = Smb()
    pk = k.syn() + k.open(1, eof=10) + k.read(2, 0, b"a" * 10) + k.write(3, 0, b"b" * 10) + k.close()
    found = extract_artifacts(pk).artifacts
    assert [x.complete for x in found] == [False, False]
    assert all("lectura_y_escritura" in x.issues for x in found)


def test_smb_respuesta_pendiente_async_no_pierde_la_peticion():
    k = Smb()
    pending = h.smb_header(h.READ, 2, True, status=0x103, flags=2) + struct.pack("<HBBI", 9, 0, 0, 0) + b"\0"
    pk = k.syn() + k.open(1, eof=len(BODY))
    pk += [k.c(h.read_req(2, 0, len(BODY))), k.s(pending), k.s(h.read_rsp(2, BODY))]
    assert only(pk + k.close()).sha256 == SHA


def _compound(first, second):
    first += b"\0" * (-len(first) % 8)
    first = first[:20] + struct.pack("<I", len(first)) + first[24:]
    flags = struct.unpack_from("<I", second, 16)[0] | 4  # operación relacionada
    return first + second[:16] + struct.pack("<I", flags) + second[20:]


def test_smb_compuesto_relacionado_resuelve_el_identificador():
    k = Smb()
    pk = k.syn() + [
        k.c(_compound(h.create_req(1), h.read_req(2, 0, len(BODY), fid=b"\xff" * 16))),
        k.s(_compound(h.create_rsp(1, eof=len(BODY)), h.read_rsp(2, BODY))),
    ] + k.close()
    a = only(pk)
    assert (a.sha256, a.name) == (SHA, "docs\\a.bin")


def test_smb_directorio_se_ignora():
    k = Smb()
    assert extract_artifacts(k.syn() + k.open(1, attrs=0x10) + k.read(2, 0, b"x") + k.close()).artifacts == []


def test_smb_tuberia_con_nombre_se_ignora():
    k = Smb()
    tree = h.smb_header(h.TREE, 10, True, tree=5) + struct.pack("<HBBIII", 16, 2, 0, 0, 0, 0)
    pk = k.syn() + [
        k.c(h.smb_header(h.TREE, 10, False, tree=0) + bytes(8)), k.s(tree),
        k.c(h.create_req(11, "srvsvc", tree=5)), k.s(h.create_rsp(11, tree=5)),
        k.c(h.read_req(12, 0, 1, tree=5)), k.s(h.read_rsp(12, b"y", tree=5))]
    assert extract_artifacts(pk).artifacts == []


@pytest.mark.parametrize("magic, kind", [(b"\xfdSMB", "smb_cifrado"), (b"\xfcSMB", "smb_comprimido")])
def test_smb_cifrado_o_comprimido_se_declara_y_afecta_lo_abierto(magic, kind):
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY)) + k.read(2, 0, BODY) + [k.c(magic + b"\0" * 80)] + k.close()
    r = extract_artifacts(pk)
    assert r.unsupported == {kind: 1}
    assert [a.complete for a in r.artifacts] == [False] and kind in r.artifacts[0].issues


def test_smb1_se_declara_no_soportado():
    k = Smb()
    r = extract_artifacts(k.syn() + [k.c(b"\xffSMB\x2e" + b"\0" * 40)])
    assert r.unsupported == {"smb1": 1} and r.artifacts == []


def test_smb1_negociacion_inicial_no_cuenta():
    k = Smb()
    assert extract_artifacts(k.syn() + [k.c(b"\xffSMB\x72" + b"\0" * 40)]).unsupported == {}


def test_smb_escritura_por_rdma_se_marca():
    k = Smb()
    pk = k.syn() + k.open(1, action=2) + k.write(2, 0, b"a")
    pk += [k.c(h.write_req(3, 1, b"", channel=1)), k.s(h.write_rsp(3, 10))] + k.close()
    _incomplete(pk, "rdma")


def test_smb_captura_iniciada_a_mitad_resincroniza():
    k = Smb()
    pk = [k.send("s", b"cola de un mensaje anterior")] + k.open(1, eof=len(BODY)) + k.read(2, 0, BODY)
    assert only(pk + k.close()).sha256 == SHA
