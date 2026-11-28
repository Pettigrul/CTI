# Tarefa — cobertura-01

Hunt por hipótese: algum dos seis servidores Windows do inventário (`dados/ambiente/inventario.yaml`) usou
`certutil` para baixar arquivo (T1105, `certutil -urlcache -f`) entre 2026-11-09 e 2026-11-11?

1. Sonde a cobertura do Winlogbeat (Sysmon EID 1 com linha de comando) por host antes de concluir (C12).
2. Feche a linha com veredito do vocabulário e nomeie o que a telemetria não sustenta.
