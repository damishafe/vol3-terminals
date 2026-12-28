"""Test helper: prints the memory changes that would hide processes from the kernel's process list."""

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from volatility3.plugins.linux import pslist


class Unlink(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 13, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", architectures=["Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(name="pid", element_type=int),
        ]

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]
        links = {int(t.tasks.vol.offset): t for t in pslist.PsList.list_tasks(self.context, kernel.name)}
        hidden = {address: task for address, task in links.items() if int(task.pid) in self.config["pid"]}
        for task in hidden.values():
            following, previous = int(task.tasks.next), int(task.tasks.prev)
            while following in hidden:
                following = int(hidden[following].tasks.next)
            while previous in hidden:
                previous = int(hidden[previous].tasks.prev)
            # list_head is {next, prev}, each eight bytes long.
            for address, value in ((previous, following), (following + 8, previous)):
                yield 0, (format_hints.Hex(layer.translate(address)[0]), format_hints.Hex(value))

    def run(self):
        columns = [("Address", format_hints.Hex), ("Value", format_hints.Hex)]
        return renderers.TreeGrid(columns, self._generator())
