"""SMB2: el mismo tramo TCP repetido con otro contenido no puede dar un hash."""
import hashlib

from backend.domain.artifacts import model
from backend.domain.artifacts.extract import extract_artifacts
from backend.domain.artifacts.tests import helpers as h
from backend.domain.artifacts.tests.helpers import Smb, only
from backend.domain.artifacts.tests.test_smb import BODY, SHA, _incomplete, download


def _resend(k, who, back, data):
    """Repite lo que `who` mandó empezando `back` bytes antes de su próximo número de secuencia."""
    return k.raw(who, k.seq[who] - back, data)


def _read_exchange(k, mid=2, body=BODY):
    """(paquetes, bytes del mensaje de respuesta ya enviado) de una lectura completa."""
    request = k.c(h.read_req(mid, 0, len(body)))
    blob = h.nbss(h.read_rsp(mid, body))
    return [request, k.send("s", blob)], blob


def _other(blob):
    return blob[:-1] + bytes([blob[-1] ^ 0xFF])


def test_smb_retransmision_de_lectura_con_otro_contenido_queda_incompleta():
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY))
    sent, blob = _read_exchange(k)

    pk += sent + [_resend(k, "s", len(blob), _other(blob))] + k.close()

    _incomplete(pk, "solape_distinto")


def test_smb_retransmision_de_escritura_antes_de_la_respuesta_queda_incompleta():
    k = Smb()
    pk = k.syn() + k.open(1, eof=0, action=2)
    blob = h.nbss(h.write_req(2, 0, BODY))
    pk += [k.send("c", blob), _resend(k, "c", len(blob), _other(blob)), k.s(h.write_rsp(2, len(BODY)))]

    _incomplete(pk + k.close(), "solape_distinto")


def test_smb_retransmision_distinta_despues_del_cierre_retira_el_hash():
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY))
    sent, blob = _read_exchange(k)
    after_read = k.seq["s"]
    pk += sent + k.close()

    pk += [k.raw("s", after_read - len(blob), _other(blob))]

    _incomplete(pk, "solape_distinto")


def test_smb_retransmision_distinta_no_degrada_lo_terminado_antes():
    k = Smb()
    pk = k.syn() + k.open(1, name="a", eof=len(BODY))
    pk += _read_exchange(k)[0] + k.close(3)
    pk += k.open(4, name="b", eof=len(BODY))
    sent, blob = _read_exchange(k, 5)

    pk += sent + [_resend(k, "s", len(blob), _other(blob))] + k.close(6)

    first, second = extract_artifacts(pk).artifacts
    assert (first.complete, first.sha256) == (True, SHA)
    assert not second.complete and second.sha256 is None and "solape_distinto" in second.issues


def test_smb_segmento_fuera_de_orden_repetido_con_otro_contenido_queda_incompleta():
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY))
    request = k.c(h.read_req(2, 0, len(BODY)))
    blob = h.nbss(h.read_rsp(2, BODY))
    start = k.seq["s"]
    head, tail = k.send("s", blob[:200]), k.send("s", blob[200:])

    pk += [request, tail, k.raw("s", start + 200, _other(blob[200:])), head] + k.close()

    _incomplete(pk, "solape_distinto")


def test_smb_solape_parcial_con_cola_nueva_compara_lo_ya_visto():
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY))
    request = k.c(h.read_req(2, 0, len(BODY)))
    blob = h.nbss(h.read_rsp(2, BODY))
    start = k.seq["s"]
    first = k.send("s", blob[:500])
    k.seq["s"] = start + len(blob)

    pk += [request, first, k.raw("s", start + 400, b"\x01" * 100 + blob[500:])] + k.close()

    _incomplete(pk, "solape_distinto")


def test_smb_retransmision_identica_conserva_el_hash():
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY))
    sent, blob = _read_exchange(k)

    pk += sent + [_resend(k, "s", len(blob), blob), _resend(k, "s", 100, blob[-100:])] + k.close()

    assert only(pk).sha256 == hashlib.sha256(BODY).hexdigest()


def test_smb_keepalive_de_un_byte_nulo_no_cuenta_como_solape():
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY))
    pk += [_resend(k, "c", 1, b"\0"), _resend(k, "s", 1, b"\0")]

    pk += _read_exchange(k)[0] + k.close()

    assert only(pk).sha256 == SHA


def test_smb_retransmision_anterior_al_historial_no_se_da_por_verificada(monkeypatch):
    monkeypatch.setattr(model, "MAX_HISTORY_BYTES", 64)
    k = Smb()
    pk = k.syn() + k.open(1, eof=len(BODY))
    sent, blob = _read_exchange(k)

    pk += sent + [_resend(k, "s", len(blob), blob)] + k.close()

    _incomplete(pk, "retransmision_sin_verificar")


def test_smb_captura_normal_sigue_completa_con_historial_chico(monkeypatch):
    monkeypatch.setattr(model, "MAX_HISTORY_BYTES", 64)

    assert only(download()).sha256 == SHA
