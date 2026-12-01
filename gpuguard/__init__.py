"""gpuguard: lightweight detection of GPU compute hijacking and login abuse.

Defensive tooling only. Everything in this package reads local state
(/proc, nvidia-smi, files you point it at) or data files you provide.
It never scans or contacts remote systems, except an optional webhook
that *you* configure for alert delivery.
"""

__version__ = "0.1.0"
