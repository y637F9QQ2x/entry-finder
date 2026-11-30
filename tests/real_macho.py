"""The Mach-O headers of two real executables.

Built with clang 21 (--target=<arch>-apple-macos11 -O2) and ld64.lld 21 from tests' hello.c against a
libSystem text stub: both use LC_MAIN.  Only the mach_header_64 and the load commands are kept (zlib, base64).
"""

MACHO_X86_64_HEADER = (
    'eNqFVD1LA0EQnbsk5kBRG8GPRhSiNiZaWV40QcVgRE8QEdbERHNwJpK7oOnS2FtY2Fr5BwQt/AF2dsHCVrDxD1iIe7eTZLJudGAI'
    'L7v79s2bnXv5+vyOAmghgIYOAEM81yIAlzAJfoz5mCdjW8nV9H56Owu/QoP/w+d51XweK71nKc5PSgcQR0hCoMMrXnidbTLfVUTw'
    'TRMcprxhaFDImOvV8m5Pvnvk6yNYJ+cNzkfXBR8rFZ2zYlXB94R84wTrf+o7cr2qXT7poa8p6WtGum3UJVsZq5XP7XKB2eXjioLv'
    'DfmWhjtY/6evNwFPKmkl2Up2c8dq9S/o63B3P1s4hKnhX4ydVLwunWo+g7yPENnfp9D10eYhCwlJV0KtS2/rcHLMrZ/mKw4786o9'
    '+QyCqa6o1APGCjkvJ9dJ3pPEZ0h8Kv/FfGbWNzfSqfVWL030VutgIFiT5naKz38C9/l3G/x3lI6jKSxKmMIyvyZ/vWSK2Xw2hY5+'
    'nlvQfYcueaqKR1Nd5yA+nQGe8ZpbjTt2Pl6oOwVcn0AdmUzqfXd3IXV7F3uwrg8+FvGcqLE/SA3Et8DQRmCW1zuK3wca/j1LQGuf'
    'CSaifTfPnbrrFU/nl+e5DjsvdsXwCR2if3OIS+j7Dxc+c48='
)  # 1384 bytes, 15 load commands

MACHO_ARM64_HEADER = (
    'eNqFlM9LAkEUx9+uWQtKeAmKCCKiH5e0Th2zlIpEJRWiy6RpubBpuCvlzUuH/gOv/Rddgu3WrUuHbhF06NI9gqKZnZc+p7UePJbn'
    'zHzm+96b5/3H21cYQANuOvcI970gwAVMi59ggvsWd8ay8c3kfnI3A79Mg/9NcB41wckn9/I+59eUAxgHiYOnw6mcO71tKq8TlLwY'
    'iXXKHYI2DRmznWbJHsi7Q16YxJRncB5dlzxWrVinlYYP7wF5syT+W9+h7TTM2vEAfe/IGyYxNV0pK2PN2plZKzOzdlT34QmQ4K1G'
    'erH+T187HicRz8fZRiady//0r6+vyjeAruGbY+y47vTp9OcZ5H0E+mX/0vXa5ZCFtqKr7a9L7+qwisxunZTqFjt1GgN5BomprhGl'
    'B4yVi05RzZO8J4VnKDy/+sv5TG2nd5KJ7Z9eupKzFujFQGJNmdsZrjyG+8TdBv+Ok/VpV/Yp5srZEjmJ9aorZ/POlTpC3LPQf4eu'
    '1NTPrl3/PEfF3Thf0abdiFpmKVpuWWVcn0QdqVQiUygsJ64un18+OzdPK3hO5hjyXPPGi+emjcECz3cc/x+oiXtWgeY+701Y927u'
    'uZbtVE6W1pe4DrMkd83hOz7A+i1iXMW6T2EcueX10wG+AdFjfe4='
)  # 1400 bytes, 16 load commands
