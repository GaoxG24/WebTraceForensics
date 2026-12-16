from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytsk3

from webtrace_forensics.modelos import Artefacto, Evidencia, Hash
from webtrace_forensics.nucleo import ewf, huellas, rutas, zona

EXTENSIONES = (".dd", ".raw", ".img", ".001", ".bin", ".e01")
LIMITE = 2 * 1024**3
BLOQUE = 1024 * 1024
FORMATOS = ("NTFS", "FAT12", "FAT16", "FAT32", "EXFAT", "EXT2", "EXT3", "EXT4", "HFS", "ISO9660")
TIPOS = {
    int(getattr(pytsk3, f"TSK_FS_TYPE_{n}")): n for n in FORMATOS if hasattr(pytsk3, f"TSK_FS_TYPE_{n}")
}


def particiones(imagen: pytsk3.Img_Info) -> list[tuple[int, str]]:
    try:
        tabla = pytsk3.Volume_Info(imagen)
        lista = [
            (parte.start * tabla.info.block_size, parte.desc.decode("utf-8", "replace"))
            for parte in tabla
            if int(parte.flags) == int(pytsk3.TSK_VS_PART_FLAG_ALLOC)
        ]
    except OSError:
        lista = []
    return lista or [(0, "Volumen único sin tabla de particiones")]


def recorrer(disco: pytsk3.FS_Info) -> Iterator[tuple[str, pytsk3.File]]:
    pila = [(disco.open_dir(path="/"), "")]
    vistos: set[int] = set()
    while pila:
        carpeta, base = pila.pop()
        for entrada in carpeta:
            info = entrada.info
            if info.name is None or info.meta is None:
                continue
            nombre = info.name.name.decode("utf-8", "replace")
            if nombre in (".", "..", "$OrphanFiles"):
                continue
            ruta = f"{base}/{nombre}"
            if info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                if info.meta.addr in vistos:
                    continue
                vistos.add(info.meta.addr)
                try:
                    pila.append((entrada.as_directory(), ruta))
                except OSError:
                    continue
            elif info.meta.type == pytsk3.TSK_FS_META_TYPE_REG:
                yield ruta.lstrip("/"), entrada


def extraer(entrada: pytsk3.File, destino: Path) -> int:
    total = entrada.info.meta.size
    if total > LIMITE:
        raise OSError("supera el tamaño máximo admitido")
    hecho = 0
    destino.parent.mkdir(parents=True, exist_ok=True)
    with destino.open("wb") as salida:
        while hecho < total:
            bloque = entrada.read_random(hecho, min(BLOQUE, total - hecho))
            if not bloque:
                break
            salida.write(bloque)
            hecho += len(bloque)
    return hecho


def admitir(origen: Path) -> None:
    if not origen.is_file():
        raise RuntimeError("El archivo de imagen no existe.")
    if origen.suffix.lower() == ".ex01":
        raise RuntimeError("El formato Ex01 no está soportado. Use una imagen E01 o .dd (raw).")
    if origen.suffix.lower() not in EXTENSIONES:
        raise RuntimeError(f"Formato no admitido. Use una imagen {', '.join(EXTENSIONES)}.")
    if not origen.stat().st_size:
        raise RuntimeError("El archivo de imagen está vacío.")
    if ewf.es(origen):
        ewf.validar(origen)


def proteger(destino: Path, origen: str | Path) -> None:
    if destino.exists() and Path(origen).exists() and destino.samefile(origen):
        raise RuntimeError("No se puede escribir sobre la imagen forense.")


def recuperar(origen: Path, art: Artefacto, destino: Path) -> Hash:
    admitir(origen)
    proteger(destino, origen)
    lector = ewf.abrir(origen)
    try:
        disco = pytsk3.FS_Info(lector, offset=art.particion)
        extraer(disco.open_meta(inode=int(art.inodo)), destino)
    finally:
        lector.close()
    return huellas.calcular(destino, "Exportado")


def leer(origen: Path, destino: Path) -> tuple[Evidencia, list[Hash]]:
    admitir(origen)
    imagen = ewf.abrir(origen)
    try:
        return explorar(origen, destino, imagen)
    finally:
        imagen.close()


def explorar(origen: Path, destino: Path, imagen: pytsk3.Img_Info) -> tuple[Evidencia, list[Hash]]:
    hashes: list[Hash] = []
    evidencia = Evidencia(nombre=origen.name, ruta=str(origen.resolve()), tamano=origen.stat().st_size)
    sistemas: list[str] = []
    mapa: list[str] = []
    todas: list[str] = []
    usuarios: set[str] = set()
    ubicada = False

    for inicio, descripcion in particiones(imagen):
        mapa.append(f"offset {inicio}: {descripcion}")
        try:
            disco = pytsk3.FS_Info(imagen, offset=inicio)
        except OSError:
            evidencia.bitacora.append(f"Sin sistema de archivos reconocible en offset {inicio}.")
            continue
        sistemas.append(TIPOS.get(int(disco.info.ftype), "Desconocido"))
        if not ubicada and (hallada := zona.detectar(disco, destino / f"zona_{inicio}")):
            ubicada = True
            evidencia.zona, evidencia.zona_texto, evidencia.zona_fuente, copia = hallada
            if copia:
                hashes.append(huellas.calcular(copia, "Configuración de zona horaria"))
                hashes[-1].ruta = evidencia.zona_fuente
        for ruta, entrada in recorrer(disco):
            todas.append(ruta)
            if usuario := rutas.usuario(ruta):
                usuarios.add(usuario)
            if not int(entrada.info.name.flags) & int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC):
                evidencia.archivos.add(ruta.lower())
            tipo = rutas.tipo(ruta)
            if not tipo:
                continue
            navegador = rutas.navegador(ruta)
            if navegador == rutas.DESCONOCIDO and "user data" not in ruta.lower():
                continue
            inodo = str(entrada.info.meta.addr)
            borrado = bool(int(entrada.info.name.flags) & int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC))
            base = destino / f"part_{inicio}"
            if borrado:
                base = base / "eliminados" / inodo
            copia = base / rutas.segura(ruta)
            try:
                tamano = extraer(entrada, copia)
            except OSError as error:
                evidencia.bitacora.append(f"No se pudo extraer {ruta}: {error}")
                continue
            if not tamano:
                continue
            hashes.append(huellas.calcular(copia, "Artefacto extraído", f"Inodo {inodo}"))
            hashes[-1].ruta = ruta
            evidencia.artefactos.append(
                Artefacto(
                    navegador=navegador,
                    usuario=rutas.usuario(ruta) or "Usuario desconocido",
                    perfil=rutas.perfil(ruta),
                    tipo=f"{tipo} [eliminado]" if borrado else tipo,
                    origen=f"imagen:{ruta}",
                    copia=str(copia),
                    inodo=inodo,
                    tamano=tamano,
                    particion=inicio,
                    sha256=hashes[-1].sha256,
                )
            )

    if not sistemas:
        raise RuntimeError("No se reconoció ningún sistema de archivos en la imagen.")
    evidencia.sistema = ", ".join(dict.fromkeys(sistemas))
    evidencia.particiones = " | ".join(mapa)
    evidencia.so = rutas.sistema(todas)
    evidencia.usuarios = sorted(usuarios)
    evidencia.navegadores = sorted({a.navegador for a in evidencia.artefactos})
    evidencia.detalle = f"{len(evidencia.artefactos)} artefacto(s) extraídos con The Sleuth Kit."
    return evidencia, hashes
