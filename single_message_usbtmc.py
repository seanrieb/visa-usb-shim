"""Opt-in USBTMC single-message writes for PyVISA-py 0.8.1.

Keep the upstream read logic, but route raw OUT transfers through the
configured timeout.  No changes to the installed package on disk.
"""
import logging
from importlib.metadata import version
from pyvisa_py.protocols import usbtmc

log = logging.getLogger(__name__)

def install():
    if version("pyvisa-py") != "0.8.1":
        raise RuntimeError("Single-message transport tested against source of pyvisa-py 0.8.1 only")

    def raw_write(self, data):
        n = self.usb_send_ep.write(data, timeout=self.timeout)
        if n != len(data):
            raise IOError(f"Short USB OUT transfer: {n}/{len(data)} bytes")
        return n

    def tmc_write(self, data):
        self._btag = (self._btag % 255) + 1
        packet = usbtmc.BulkOutMessage.build_array(self._btag, True, data)
        log.debug("USBTMC OUT tag=%d payload=%d framed=%d maxpacket=%d timeout=%r",
                  self._btag, len(data), len(packet),
                  self.usb_send_ep.wMaxPacketSize, self.timeout)
        raw_write(self, packet)
        return len(data)

    usbtmc.USBRaw.write = raw_write
    usbtmc.USBTMC.write = tmc_write
