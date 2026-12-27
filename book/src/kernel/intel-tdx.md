# Intel TDX

Asterinas can serve as a secure guest OS for Intel TDX-protected virtual machines (VMs).
This documentation describes
how Asterinas can be run and tested easily on a TDX-enabled Intel server.

Intel TDX (Trust Domain Extensions) is a Trusted Execution Environment (TEE) technology
that enhances VM security
by creating isolated, hardware-enforced trust domains
with encrypted memory, secure initialization, and attestation mechanisms.
For more information about Intel TDX, jump to the last section.

## Why choose Asterinas for Intel TDX

VM TEEs such as Intel TDX deserve a more secure option for its guest OS than Linux.
Linux,
with its inherent memory safety issues and large Trusted Computing Base (TCB),
has long suffered from security vulnerabilities due to memory safety bugs.
Additionally,
when Linux is used as the guest kernel inside a VM TEE,
it must process untrusted inputs
(over 1500 instances in Linux, per Intel's estimation)
from the host (via hypercalls, MMIO, and etc.).
These untrusted inputs create new attack surfaces
that can be exploited through memory safety vulnerabilities,
known as Iago attacks.

Asterinas offers greater memory safety than Linux,
particularly against Iago attacks.
Thanks to its framekernel architecture,
the memory safety of Asterinas relies solely on the Asterinas Framework,
excluding the safe device drivers built on top of the Asterinas Framework
that may handle untrusted inputs from the host.
For more information, see [our talk on OC3'24](https://www.youtube.com/watch?v=3AQ5lpXujGo).

## Prepare the Intel TDX environment

Please make sure your server supports Intel TDX.

See [this guide](https://github.com/canonical/tdx#4-setup-host-os)
or other materials to enable Intel TDX in host OS.

To verify the TDX host status,
you can type:

```bash
dmesg | grep "TDX module initialized"
```

The following result is an example:

```bash
[   20.507296] tdx: TDX module initialized.
```

`TDX module initialized` means TDX module is loaded successfully.

## Build and run Asterinas

1. Download the latest source code.

    ```bash
    git clone https://github.com/asterinas/asterinas
    ```

2. Run a Docker container as the development environment.

    ```bash
    docker run -it --privileged --network=host -v /dev:/dev -v $(pwd)/asterinas:/root/asterinas asterinas/dev:0.19.0-20261012
    ```

3. Inside the container,
go to the project folder to build and run Asterinas.

    ```bash
    make run_kernel INTEL_TDX=1
    ```

If everything goes well,
Asterinas is now up and running inside a TD.

## Check attestation inside a TD

Choose the interface according to what you need to check.
Only the quote path below needs a Quote Generation Service (QGS).

### Request a local report

Open `/dev/tdx_guest` and issue `TDX_CMD_GET_REPORT0`
using the [Linux TDX guest ABI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/tdx-guest.h).
Set all 64 bytes of `reportdata` in a `struct tdx_report_req` before the ioctl.
On success, compare the REPORTDATA field in the 1024-byte TDREPORT
with the input.
Repeat with a different input to check that the report was refreshed.
This checks the local report interface.
A remote verifier needs a signed quote.

### Request a quote

Configure the VMM to reach a QGS and mount configfs at `/sys/kernel/config`.
Create a fresh directory under `/sys/kernel/config/tsm/report/` for each request.
Write the 64 bytes of report data to its `inblob` file in one binary write,
check the write count, then read the binary quote from `outblob`.
Remove the request directory when finished.

The QGS helps the guest obtain a quote.
A verifier must check the signature and attestation collateral,
apply its TCB and measurement policy,
and check that REPORTDATA binds the quote to its fresh challenge.
See the [Linux TDX attestation overview](https://docs.kernel.org/arch/x86/tdx.html).

### Read measurement registers

The measurement files under
`/sys/devices/virtual/misc/tdx_guest/measurements/`
contain binary values.
For example, these read-only checks should each count 48 bytes:

```sh
cd /sys/devices/virtual/misc/tdx_guest/measurements/ || exit 1
wc -c < mrtd:sha384
wc -c < rtmr0:sha384
```

The regression runner in `test/initramfs/src/regression/intel_tdx/run_test.sh`
currently skips `gen_quote` on the self-hosted test setup.
Its `tsm_mr` test extends the runtime measurement registers.
Run it only in a disposable TD if the original measurements must be preserved.

## Using GDB to debug

A Trust Domain (TD) is debuggable if its `ATTRIBUTES.DEBUG` bit is 1.
In this mode, the host VMM can use Intel TDX module functions
to read and modify TD VCPU state and TD private memory,
which are not accessible when the TD is non-debuggable.

Start Asterinas in a GDB-enabled TD and wait for debugging connection:

```bash
make gdb_server INTEL_TDX=1
```

Behind the scene, this command adds `debug=on` configuration to the QEMU parameters
to enable TD debuggable mode.

The server will listen at the default address specified in `Makefile`,
i.e., a local TCP port `:1234`.

Start a GDB client in another terminal:

```bash
make gdb_client INTEL_TDX=1
```

Note that you must use hardware assisted breakpoints
because KVM is enabled when debugging a TD.

## About Intel TDX

Intel® Trust Domain Extensions (Intel® TDX)
is Intel's newest confidential computing technology.
This hardware-based trusted execution environment (TEE)
facilitates the deployment of trust domains (TD),
which are hardware-isolated virtual machines (VM) designed to
protect sensitive data and applications from unauthorized access.

A CPU-measured Intel TDX module enables Intel TDX.
This software module runs in a new CPU Secure Arbitration Mode (SEAM)
as a peer virtual machine manager (VMM),
and supports TD entry and exit
using the existing virtualization infrastructure.
The module is hosted in a reserved memory space
identified by the SEAM Range Register (SEAMRR).

Intel TDX uses hardware extensions for managing and encrypting memory
and protects both the confidentiality and integrity
of the TD CPU state from non-SEAM mode.

Intel TDX uses architectural elements such as SEAM,
a shared bit in Guest Physical Address (GPA),
secure Extended Page Table (EPT),
physical-address-metadata table,
Intel® Total Memory Encryption – Multi-Key (Intel® TME-MK),
and remote attestation.

Intel TDX ensures data integrity, confidentiality, and authenticity,
which empowers engineers and tech professionals
to create and maintain secure systems,
enhancing trust in virtualized environments.

For more information,
please refer to [Intel TDX website](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/overview.html).
