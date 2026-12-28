"""Test helper: prints where a memory image keeps the parts of each terminal that damage.py changes."""

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from volatility3.plugins.terminals.finder import TerminalFinder


class Fields(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 13, 0)

    @classmethod
    def get_requirements(cls):
        return [requirements.ModuleRequirement(name="kernel", architectures=["Intel64"])]

    def _generator(self):
        finder = TerminalFinder(self.context, self.config["kernel"])
        kernel, layer = finder.kernel, finder.layer
        for terminal in finder.find():
            tty = terminal.tty
            data = kernel.object("n_tty_data", offset=int(tty.disc_data), absolute=True)
            fields = {
                "typed buffer": tty.disc_data,
                "typed read_head": data.read_head,
                "link": tty.link,
                "window": tty.winsize,
                "driver": tty.driver,
                "driver lines": tty.driver.num,
            }
            if tty.link:
                fields["screen driver"] = tty.link.driver
            if terminal.leader:
                fields["leader comm"] = terminal.leader.comm
            for name, field in fields.items():
                physical = layer.translate(field.vol.offset)[0]
                yield 0, (terminal.name, finder.filesystem(tty), name, format_hints.Hex(physical))

    def run(self):
        columns = [("Terminal", str), ("Devpts", str), ("Field", str), ("Address", format_hints.Hex)]
        return renderers.TreeGrid(columns, self._generator())
