# Changelog

Todos los cambios notables de este proyecto se documentan en este archivo.
Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/);
versiones según [SemVer](https://semver.org/lang/es/).

## [2027-A.0] - 2026-12-02

### Agregado

- **salida**: devolver 1 cuando el programa termina con un código de error (`efaa579`)
- **explain**: `hal explain --resumen`, la causa en el código C sin jerga (Ola 10, QoL #472) (`986aa8b`)
- **pila**: recursión sin caso base, caso base inalcanzable, marco gigante y búfer local (Ola 10, QoL #870, #474) (`057d0e3`)
- **crash**: comando de bishop para ver la falla paso a paso (Ola 10, QoL #453, #71) (`b574c53`)
- **json**: archivo relativo y explicación en el hallazgo común (`308a8db`)
- **crash**: taxonomía común, esquema JSON del crash y script de gdb (`c4b5645`)
- **pista**: modo pista para evaluaciones, sin la línea ni la corrección (revisión 05 §3) (`e6e7da7`)

### Cambiado

- **inspector**: capturar la falla con la API Python de gdb en lugar de leer su texto (ola R3) (`fd97dbf`)
- **hal**: partir cli.py y explainer.py (presentación, comandos secundarios y diagnóstico por señal) (`e906b6d`)
- **cli**: tomar el contrato de línea de comandos y los textos en español de yutani (N-ECO-14) (`969778e`)

### Corregido

- **senales**: ignorar marcos de libc con ruta relativa (ej. ./nptl/) (`ba46aa9`)
- **captura**: detectar la pila pisada también con gdb 15 (`5d3e859`)
- **presentacion**: no mostrar como éxito un programa que terminó con error (`02a0962`)
- **captura**: leer la dirección de la falla de $_siginfo en Windows (`8a8779b`)
- **mensajes**: unificar términos con el apunte (lazo, tiempo límite, falla) (`3d2c291`)
- **inspector**: parsear senales con hilos en gdb y variables locales en traza (`db9701b`)
- **crash**: recursión sin caso base y puntero a una local retornado, explicados (`4591509`)
- **windows**: compilar al .exe y aceptar el binario sin .exe (N-ECO-10) (`3df55f1`)
- **inspector**: leer los marcos de gdb con rutas de Windows (N-ECO-22) (`2b39fff`)
- **cli**: no dar por buena una entrada que HAL no pudo diagnosticar (N-ECO-18) (`9d99308`)

### Documentación

- **readme**: actualizar información de contacto (`06bb284`)
- **readme**: regenerar la referencia de comandos (hal explain) (`b66f467`)
- **readme**: códigos de salida y salida JSON en la referencia generada (N-ECO-09) (`9bcb52f`)
- **manual**: instalar desde git y no desde la ruta local del docente (N-ECO-21) (`8e66378`)
- **readme**: referencia generada de requisitos por sistema y comandos (N-ECO-09) (`7bb8c74`)

### Mantenimiento

- **deps**: actualizar pines de dependencias con yutani en INGCOM-UNRN (`0a5250c`)
- **deps**: actualizar pin de yutani a 6e42d7ab (`35ec5e9`)
- **deps**: apuntar yutani a INGCOM-UNRN (`657a879`)
- **windows**: tope de 20 minutos para el job de Windows (`c12437d`)
- **workflows**: actualizar setup-uv a v7 para soporte nativo de Node 24 (`fa03b5e`)
- **windows**: aceptar SIGTRAP en invalid free de UCRT64 (`a9d8e43`)
- **mypy**: tipos del paquete sin errores y exigidos en el CI (`10773fc`)
- **ruff**: exigir las reglas B (bugbear, sin B008) (`4f938d1`)
- **imports**: quitar los imports sin usar y exigirlo en el CI (ruff F401, N-ECO-08) (`684dc0b`)
- **deps**: sube yutani a cf49348 (problemas de YAML en español) y alinea fijaciones (`6a32c88`)
- **deps**: subir yutani a 31f79c9 y las herramientas de las que depende (`713549c`)
- **windows**: el job de Windows pasa a ser bloqueante (N-ECO-10) (`b54ea5e`)
- **windows**: los dos tests que fallaban en el runner de Windows (N-ECO-10) (`25e4819`)
- **deps**: subir nostromo a 6469841 (N-NOSTROMO-01, N-ECO-10) (`2246238`)
- **deps**: subir yutani a 4b99a42 (N-ECO-14) (`308d4d4`)
- probar en Windows con MSYS2 UCRT64, por ahora como informativo (N-ECO-10) (`3c228e8`)
- habilitar los user namespaces para el sandbox de nostromo (`8bcd3ff`)
- **reproductor**: comparar el error sin los códigos ANSI que agrega Typer en el CI (`dabd654`)
- **deps**: declarar vasquez, daedalus y nostromo como extras en lugar de importarlos de carpetas hermanas (N-ECO-01) (`a5b825f`)

## [0.2.0] - 2026-09-28

Primera versión con registro de cambios; lo anterior está en el historial de git.

### Agregado

- **cli**: cumplir el contrato de línea de comandos de LINEAMIENTOS §3.2 (N-ECO-04) (`f289f5e`)

### Corregido

- **generate-reproducer**: compilar en un directorio temporal propio y citar ruta, entrada y argumentos (N-HAL-02) (`fb0a82a`)

### Documentación

- agregar el texto de la licencia GPL-3.0-or-later que declara pyproject (N-ECO-06) (`635fab1`)
- incorporar manual de uso integral y referencia tecnica (hal) (`83a5dc1`)

### Mantenimiento

- **calidad**: verificar errores de Python y dependencias vulnerables (N-ECO-08, N-ECO-13) (`e0bffe3`)
- **deps**: mover las dependencias de desarrollo a dependency-groups (N-ECO-07) (`bfef488`)
