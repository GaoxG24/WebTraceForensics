from __future__ import annotations

from collections import Counter

from webtrace_forensics.analisis.datos import Datos
from webtrace_forensics.modelos import AUSENTE, BORRADO, RECUPERADO, Resumen, Seccion

PRINCIPALES = 10
NOMBRES = 3


def cuenta(total: int, uno: str, varios: str) -> str:
    return f"{total} {uno if total == 1 else varios}"


def sitios(resumen: Resumen) -> list[Seccion]:
    lineas = [
        ("", s.dominio, f": {cuenta(s.visitas, 'visita', 'visitas')}")
        for s in resumen.sitios[:PRINCIPALES] if s.visitas
    ]
    return [Seccion("Sitios más visitados", lineas, numerada=True)] if lineas else []


def consultas(datos: Datos) -> list[Seccion]:
    if not datos.busquedas:
        return []
    lineas = [(f"Se registran {cuenta(len(datos.busquedas), 'búsqueda', 'búsquedas')}.",)]
    consulta, veces = Counter(b.consulta for b in datos.busquedas).most_common(1)[0]
    if veces > 1:
        lineas.append(("La búsqueda más repetida fue ", f'"{consulta[:120]}"', f" ({veces} veces)."))
    extremos = []
    for navegador in sorted({b.navegador for b in datos.busquedas}):
        fechadas = [b for b in datos.busquedas if b.navegador == navegador and b.us]
        if fechadas:
            for rotulo, busqueda in (("primera", fechadas[0]), ("última", fechadas[-1])):
                extremos.append(
                    ("", navegador, f', {rotulo} búsqueda: "{busqueda.consulta[:120]}" ({busqueda.fecha})')
                )
    secciones = [Seccion("Búsquedas", lineas)]
    if extremos:
        secciones.append(Seccion("Primera y última búsqueda por navegador", extremos))
    return secciones


def descargas(datos: Datos, resumen: Resumen) -> list[Seccion]:
    if not datos.descargas:
        return []
    lineas = [(f"Se registran {cuenta(len(datos.descargas), 'descarga', 'descargas')}.",)]
    principales = [s for s in resumen.sitios if s.visitas][:PRINCIPALES]
    for puesto, sitio in enumerate(principales, 1):
        archivos = [d.archivo for d in datos.descargas if d.dominio == sitio.dominio]
        if not archivos:
            continue
        muestra = ", ".join(archivos[:NOMBRES]) + (" y otros" if len(archivos) > NOMBRES else "")
        verbo = "se descargó" if len(archivos) == 1 else "se descargaron"
        lineas.append(
            (
                "Desde ", sitio.dominio,
                f" (puesto {puesto} en visitas) {verbo} {cuenta(len(archivos), 'archivo', 'archivos')}: {muestra}.",
            )
        )
    if principales and len(lineas) == 1:
        lineas.append((f"Ninguna descarga proviene de los {PRINCIPALES} sitios más visitados.",))
    for descarga in [d for d in datos.descargas if d.aviso != "Sin aviso"][:NOMBRES]:
        lineas.append(
            (
                "El navegador marcó con advertencia el archivo ", descarga.archivo,
                ", descargado desde ", descarga.dominio or "un origen desconocido", ".",
            )
        )
    return [Seccion("Descargas", lineas)]


def cookies(datos: Datos, resumen: Resumen) -> list[Seccion]:
    if not datos.cookies:
        return []
    lineas = [(f"Se encontraron {cuenta(len(datos.cookies), 'cookie', 'cookies')}.",)]
    if resumen.sitios and resumen.sitios[0].visitas:
        primero = resumen.sitios[0]
        lineas.append(
            (
                "El sitio más visitado, ", primero.dominio,
                f", tiene {cuenta(primero.cookies, 'cookie asociada', 'cookies asociadas')}.",
            )
        )
    return [Seccion("Cookies", lineas)]


def eliminados(datos: Datos) -> list[Seccion]:
    recuperados = [v for v in datos.visitas if v.condicion == RECUPERADO]
    borrados = sum(
        1
        for lista in (
            datos.visitas, datos.busquedas, datos.descargas, datos.cookies, datos.autocompletado,
            datos.extensiones,
        )
        for registro in lista
        if registro.condicion == BORRADO
    )
    lineas = []
    if recuperados:
        lineas.append(
            (
                f"Se recuperaron {cuenta(len(recuperados), 'registro', 'registros')} de historial del espacio "
                "libre de las bases de datos. Son registros que el navegador eliminó o reemplazó; la fecha, "
                "cuando se pudo leer, corresponde a su última visita registrada y debe contrastarse.",
            )
        )
        for visita in recuperados[-NOMBRES:]:
            lineas.append(("Por ejemplo, ", visita.dominio or visita.url, f" ({visita.fecha})."))
    if borrados:
        lineas.append(
            (
                f"{cuenta(borrados, 'registro proviene', 'registros provienen')} de archivos de navegador "
                "eliminados del sistema de archivos que aún se podían leer.",
            )
        )
    for descarga in [d for d in datos.descargas if d.condicion == AUSENTE]:
        lineas.append(
            (
                "El archivo descargado ", descarga.archivo,
                f" ({descarga.fecha}, desde {descarga.dominio or 'un origen desconocido'}) ya no está en "
                "su carpeta: fue eliminado o movido.",
            )
        )
    return [Seccion("Registros eliminados o recuperados", lineas)] if lineas else []


def formularios(datos: Datos) -> list[Seccion]:
    if not datos.autocompletado:
        return []
    lineas = [(f"Se encontraron {cuenta(len(datos.autocompletado), 'entrada', 'entradas')} de autocompletado.",)]
    for entrada in sorted(datos.autocompletado, key=lambda a: -a.veces)[:NOMBRES]:
        lineas.append(
            ("El campo ", entrada.campo, f" se usó {cuenta(entrada.veces, 'vez', 'veces')} con el valor \"{entrada.valor[:80]}\".")
        )
    return [Seccion("Autocompletado de formularios", lineas)]


def extensiones(datos: Datos) -> list[Seccion]:
    if not datos.extensiones:
        return []
    lineas = [(f"Se encontraron {cuenta(len(datos.extensiones), 'extensión', 'extensiones')} instaladas.",)]
    for extension in datos.extensiones[:PRINCIPALES]:
        lineas.append(("", extension.nombre, f" ({extension.navegador}, {extension.activa.lower()})."))
    return [Seccion("Extensiones de los navegadores", lineas)]


def actividad(resumen: Resumen, zona: str) -> list[Seccion]:
    lineas = []
    if resumen.navegadores:
        navegador, total = max(resumen.navegadores.items(), key=lambda par: par[1])
        lineas.append(
            ("El navegador más utilizado fue ", navegador, f", con {cuenta(total, 'visita', 'visitas')}.")
        )
    if resumen.dias:
        dia, conteo = max(resumen.dias.items(), key=lambda par: sum(par[1].values()))
        lineas += [
            (f"La actividad va de {resumen.primero} a {resumen.ultimo}.",),
            ("El día con más actividad fue ", dia, f" ({cuenta(sum(conteo.values()), 'evento', 'eventos')})."),
            ("La franja horaria de mayor actividad fue ", resumen.pico, f", en la zona horaria {zona}."),
        ]
    return [Seccion("Navegador y actividad", lineas)] if lineas else []


def concluir(datos: Datos, resumen: Resumen, zona: str) -> list[Seccion]:
    secciones = [
        *sitios(resumen),
        *consultas(datos),
        *descargas(datos, resumen),
        *cookies(datos, resumen),
        *eliminados(datos),
        *formularios(datos),
        *extensiones(datos),
        *actividad(resumen, zona),
    ]
    vacia = Seccion("Sin registros", [("No hay datos de navegación para mostrar.",)])
    return secciones or [vacia]
