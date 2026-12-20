# RustCache v0.4.1 (WinFsp) — Acelerador de Bloques HDD + SSD para Windows 11

Aplicación nativa ligera en Rust que combina un **SSD (caché L2 con compresión LZ4)** y **RAM elástica (caché L1)** para acelerar videojuegos y archivos en un **HDD mecánico** mediante bloques de **64 KB en tiempo real**, usando el driver firmado de **WinFsp** (compatible con Secure Boot y sin riesgo de BSOD).

## Novedades de la versión v0.4.1 (Estabilización QA)

- **Fix crítico de registro en x64 (`HKEY_CURRENT_USER`):** corrección de extensión de signo (`0x8000_0001u32 as i32 as isize`) para que "Iniciar con Windows 11" funcione sin error 6.
- **Estado de archivo compartido (`SharedFileState`):** todos los handles concurrentes del mismo archivo comparten `file_hash`, tamaño y bandera de escritura; elimina datos obsoletos ante lecturas/escrituras simultáneas.
- **Soporte completo de `FILE_DELETE_ON_CLOSE` y atributos NTFS en `create()`:** los archivos temporales de juegos, launchers y shaders se borran correctamente al cerrarse y respetan `HIDDEN`/`READONLY`/`SYSTEM`.
- **`rename()` atómico vía `SetFileInformationByHandle(FileRenameInfo)`:** evita `ERROR_SHARING_VIOLATION` en guardados atómicos (`save.tmp → save.dat`), invalida origen/destino y limpia prefijos al renombrar carpetas.
- **Exclusión mutua A/B (`persist_lock`):** impide que un checkpoint periódico sobrescriba un vaciado manual de caché.
- **Hilo dueño dedicado para `FileSystemHost`:** elimina cualquier riesgo de `!Send` al compilar con `winfsp 0.12` y garantiza cierre limpio sin montajes huérfanos.
- **Contadores por juego lock-free (`Arc<GameCounterAtomics>`):** cero `Mutex` y cero asignaciones de `String` en la ruta caliente `read()`.
- **Recuperación de espacio sparse (`FSCTL_SET_ZERO_DATA`):** libera páginas sobrantes en slots comprimidos con LZ4.
- **Descriptores de seguridad compatibles con NTFS y exFAT** (`STATUS_BUFFER_OVERFLOW` real + fallback en volúmenes sin ACL).
- **Modo Carpeta blindado:** valida carpeta padre, impide recursión dentro del HDD origen y suma botón **Explorar...**.
- **Consumo gráfico 0% en bandeja:** detiene el repintado de `egui` mientras la ventana está oculta, y muestra letras libres desde `D:\` hasta `Z:\`.

## Compilación automática en GitHub Actions

1. Crea un repositorio en GitHub (puede ser **privado** y gratuito).
2. Descomprime `rustcache-winfsp-v4.1.zip` y sube todo su contenido a la raíz del repositorio (incluyendo `.github/workflows/build-windows.yml`).
3. En GitHub abre **Actions** → **Build RustCache Windows** y descarga el artefacto **RustCache-Windows11-x64-v0.4.1**.

## Uso en Windows 11

1. Instala **WinFsp** una sola vez desde [winfsp.dev](https://winfsp.dev/).
2. Ejecuta `RustCache.exe`.
3. Selecciona tu **SSD caché**, tu **HDD** (o una biblioteca detectada como `SteamLibrary`), elige la letra de montaje (o una carpeta nueva) y pulsa **Combinar y Montar Automáticamente**.
