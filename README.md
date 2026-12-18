[![CI](https://github.com/eeyjx/Hardware-Assisted-Game-Security-Research/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eeyjx/Hardware-Assisted-Game-Security-Research/actions/workflows/ci.yml)
[![Update CS2 Offset Files](https://github.com/eeyjx/Hardware-Assisted-Game-Security-Research/actions/workflows/update-cs2-offsets.yml/badge.svg)](https://github.com/eeyjx/Hardware-Assisted-Game-Security-Research/actions/workflows/update-cs2-offsets.yml)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue)
![C++](https://img.shields.io/badge/C%2B%2B-17%20%2F%2020-blue)
# Hardware-Assisted Game Security Research

This repository archives the source code for a postgraduate thesis on game security, process-memory analysis, and visualization.

## Repository layout

| Directory | Description |
| --- | --- |
| [`projects/cs2-dumper-cpp-standalone`](projects/cs2-dumper-cpp-standalone/) | A standalone C++20 tool for analyzing Source 2 processes and exporting runtime structures. |
| [`projects/pwnie-island-research`](projects/pwnie-island-research/) | A local reverse-engineering research framework for the Pwn Adventure 3: Pwnie Island educational client. |
| [`projects/cs2-stage3-esp-radar`](projects/cs2-stage3-esp-radar/) | Source code, tests, and runtime assets for the CS2 Stage 3 ESP and fixed-map radar project. |

See the README in each project directory for build instructions, target environments, and limitations.

## Responsible-use notice

This repository is intended only for thesis work, offline experiments, educational research, and security analysis of software that the researcher owns or is explicitly authorized to examine. Do not use its process-memory reading, injection, hooking, or visualization features in online matches, to evade anti-cheat systems, against unauthorized systems, or in violation of software licenses or terms of service.

## Repository hygiene

The repository contains source code, tests, documentation, and required runtime assets. IDE caches, build directories, logs, backups, `node_modules`, and other reproducible artifacts are excluded from version control.
