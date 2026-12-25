89 built-in chips are added, and the GDB memory map changes for 85 others (for example RAM regions on STM32H5 chips).
Three built-in chip names changed: `STM32H523HEYxT` is now `STM32H523HE`, `STM32H533HEYxT` is now `STM32H533HE`, and `MIMXRT1180` is split into `MIMXRT1180_FlexSPI1` and `MIMXRT1180_FlexSPI2`. A target given by an old name is refused; use the new name.
A user target file that defines or lists one flash algorithm twice is now refused when the hub loads it, naming the file.
