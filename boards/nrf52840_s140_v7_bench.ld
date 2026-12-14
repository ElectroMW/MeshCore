/* XIAO repeater benchmark. Keep writable test data outside the app and the
 * standard MeshCore InternalFS and ExtraFS regions. */
SEARCH_DIR(.)
GROUP(-lgcc -lc -lnosys)

MEMORY
{
  FLASH (rx)    : ORIGIN = 0x27000, LENGTH = 0xCD000 - 0x27000
  BENCH_FS (rw) : ORIGIN = 0xCD000, LENGTH = 0x7000
  RAM (rwx)     : ORIGIN = 0x20006000, LENGTH = 0x20040000 - 0x20006000
}

PROVIDE(__bench_fs_start = ORIGIN(BENCH_FS));
PROVIDE(__bench_fs_size = LENGTH(BENCH_FS));

SECTIONS
{
  . = ALIGN(4);
  .svc_data :
  {
    PROVIDE(__start_svc_data = .);
    KEEP(*(.svc_data))
    PROVIDE(__stop_svc_data = .);
  } > RAM
  .fs_data :
  {
    PROVIDE(__start_fs_data = .);
    KEEP(*(.fs_data))
    PROVIDE(__stop_fs_data = .);
  } > RAM
} INSERT AFTER .data;

INCLUDE "nrf52_common.ld"
