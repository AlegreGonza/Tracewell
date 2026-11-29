"""ASN y país en la API: base local del usuario, con mínimo privilegio y atribución."""
import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.domain.files import FileGrants

SERVIDOR = "93.184.216.34"  # la IP pública de samples/demo.pcap
DBIP_PAIS = "93.184.216.0,93.184.216.255,US\n"
IPTOASN = "93.184.216.0\t93.184.216.255\t15133\tUS\tEDGECAST <b>\n"
UNC = r"\\servidor.invalid\recurso\base.csv"


@pytest.fixture
def permisos():
    return FileGrants()


@pytest.fixture
def client(tmp_path, permisos):
    (tmp_path / "ok").mkdir()
    c = TestClient(create_app(sampler_factory=None, allowed_dirs=[tmp_path / "ok"], grants=permisos))
    assert c.post("/api/demo").status_code == 200
    return c


def escribir(tmp_path, nombre, texto, carpeta="ok"):
    ruta = tmp_path / carpeta / nombre
    ruta.parent.mkdir(exist_ok=True)
    ruta.write_text(texto, encoding="utf-8", newline="")
    return ruta


def cargar(client, ruta):
    return client.post("/api/ip-database", json={"path": str(ruta)})


def sesiones(client):
    return client.get("/api/sessions?limit=1000").json()["items"]


def test_ip_database_sin_cargar_informa_apagada(client):
    assert client.get("/api/ip-database").json() == {
        "loaded": False, "source": None, "ranges": 0, "fields": [], "attribution": None}


def test_sessions_sin_base_no_traen_geo(client):
    assert not any({"src_geo", "dst_geo"} & s.keys() for s in sesiones(client))


def test_ip_database_carga_informa_solo_el_nombre_y_los_campos(client, tmp_path):
    r = cargar(client, escribir(tmp_path, "ip2asn.tsv", IPTOASN))

    assert r.status_code == 200, r.text
    assert r.json() == {"loaded": True, "source": "ip2asn.tsv", "ranges": 1,
                        "fields": ["asn", "country", "org"], "attribution": None}


def test_sessions_con_base_traen_geo_solo_en_la_ip_cubierta(client, tmp_path):
    cargar(client, escribir(tmp_path, "ip2asn.tsv", IPTOASN))

    items = sesiones(client)
    web = next(s for s in items if s["dst_ip"] == SERVIDOR)

    assert web["dst_geo"] == {"asn": 15133, "country": "US", "org": "EDGECAST <b>"}
    assert "src_geo" not in web
    assert all(s["dst_ip"] == SERVIDOR for s in items if "dst_geo" in s)


@pytest.mark.parametrize("url, lista", [("/api/hosts?limit=500", "items"), ("/api/analytics", "destinations")])
def test_hosts_y_destinos_con_base_traen_geo(client, tmp_path, url, lista):
    cargar(client, escribir(tmp_path, "pais.csv", DBIP_PAIS))

    filas = {f["ip"]: f for f in client.get(url).json()[lista]}

    assert filas[SERVIDOR]["geo"] == {"asn": None, "country": "US", "org": None}
    assert [ip for ip, f in filas.items() if "geo" in f] == [SERVIDOR]


def test_ip_database_quitar_apaga_el_geo(client, tmp_path):
    cargar(client, escribir(tmp_path, "pais.csv", DBIP_PAIS))

    r = client.delete("/api/ip-database")

    assert r.json()["loaded"] is False
    assert not any("dst_geo" in s for s in sesiones(client))


def test_ip_database_sobrevive_al_cierre_de_la_captura(client, tmp_path):
    cargar(client, escribir(tmp_path, "pais.csv", DBIP_PAIS))

    client.delete("/api/capture")

    assert client.get("/api/ip-database").json()["loaded"] is True


@pytest.mark.parametrize("nombre, texto, atribuye", [
    ("rangos.csv", DBIP_PAIS, True),  # CSV de 3 columnas: el formato de DB-IP país
    ("rangos.csv", "93.184.216.0,93.184.216.255,15133,EDGECAST\n", True),  # DB-IP ASN
    ("dbip-country-lite.tsv", "93.184.216.0\t93.184.216.255\tUS\n", True),  # por el nombre
    ("ip2country.tsv", "93.184.216.0\t93.184.216.255\tUS\n", False),
    ("ip2asn.tsv", IPTOASN, False),
])
def test_ip_database_atribucion_solo_si_puede_ser_dbip(client, tmp_path, nombre, texto, atribuye):
    found = cargar(client, escribir(tmp_path, nombre, texto)).json()["attribution"]

    esperado = {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"} if atribuye else None
    assert found == esperado


@pytest.mark.parametrize("ruta", [UNC, "//servidor.invalid/recurso/base.csv"])
def test_ip_database_ruta_de_red_no_autorizada_es_403(client, ruta):
    assert cargar(client, ruta).status_code == 403


def test_ip_database_ruta_de_red_autorizada_tambien_se_rechaza(client, monkeypatch):
    from backend.api.routes import enrichment

    monkeypatch.setattr(enrichment, "require_allowed_file", lambda *a, **k: UNC)

    r = cargar(client, UNC)

    assert r.status_code == 422 and "rutas de red" in r.json()["detail"]


def test_ip_database_fuera_de_las_carpetas_es_403(client, tmp_path):
    assert cargar(client, escribir(tmp_path, "pais.csv", DBIP_PAIS, "fuera")).status_code == 403


def test_ip_database_archivo_elegido_en_el_dialogo_se_admite(client, tmp_path, permisos):
    ruta = escribir(tmp_path, "pais.csv", DBIP_PAIS, "fuera")
    permisos.grant(ruta)

    assert cargar(client, ruta).status_code == 200


def test_ip_database_otra_extension_es_400(client, tmp_path):
    assert cargar(client, escribir(tmp_path, "claves.env", DBIP_PAIS)).status_code == 400


def test_ip_database_inexistente_es_404(client, tmp_path):
    assert cargar(client, tmp_path / "ok" / "nada.csv").status_code == 404


def test_ip_database_invalida_es_422_sin_repetir_contenido_y_conserva_la_anterior(client, tmp_path):
    cargar(client, escribir(tmp_path, "pais.csv", DBIP_PAIS))

    r = cargar(client, escribir(tmp_path, "mala.csv", "SECRETO=abc123\n"))

    assert r.status_code == 422
    assert "línea 1" in r.json()["detail"] and "abc123" not in r.text
    assert client.get("/api/ip-database").json()["source"] == "pais.csv"


@pytest.mark.parametrize("metodo", ["post", "delete"])
def test_ip_database_durante_otra_carga_es_409(client, tmp_path, metodo):
    ruta = escribir(tmp_path, "pais.csv", DBIP_PAIS)

    with client.app.state.ctx.state.ipdb_busy:
        r = cargar(client, ruta) if metodo == "post" else client.delete("/api/ip-database")

    assert r.status_code == 409


def test_export_con_base_no_cambia_el_esquema(client, tmp_path):
    antes = client.get("/api/export").json()

    cargar(client, escribir(tmp_path, "pais.csv", DBIP_PAIS))
    despues = client.get("/api/export").json()

    assert (despues["schema_version"], despues["sessions"]) == (1, antes["sessions"])
