from __future__ import annotations

import re

from webtrace_forensics.modelos import Caso


def validar(caso: Caso) -> dict[str, str]:
    errores: dict[str, str] = {}
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _./-]{0,39}", caso.numero):
        errores["numero"] = "Escriba el número de caso (letras, números, guiones o puntos)."
    if not 3 <= len(caso.nombre) <= 150:
        errores["nombre"] = "Escriba el nombre del caso (mínimo 3 caracteres)."
    nombre = caso.investigador
    if not 3 <= len(nombre) <= 80 or not all(c.isalpha() or c in " .'-" for c in nombre):
        errores["investigador"] = "Escriba el nombre del investigador (solo letras)."
    if not caso.fecha:
        errores["fecha"] = "Seleccione la fecha del análisis."
    if not caso.tipo:
        errores["tipo"] = "Seleccione el tipo de evidencia."
    if len(caso.descripcion) > 2000:
        errores["descripcion"] = "La descripción admite como máximo 2000 caracteres."
    if len(caso.observaciones) > 2000:
        errores["observaciones"] = "Las observaciones admiten como máximo 2000 caracteres."
    return errores


def archivo(numero: str) -> str:
    return re.sub(r"[^\w.-]+", "_", numero).strip("._") or "caso"
