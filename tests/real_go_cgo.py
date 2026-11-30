"""Byte ranges of a real Go binary that the pclntab lookup and the moduledata search read.

hello_go_cgo: go1.26.8 linux/amd64, CGO_ENABLED=1, -ldflags="-linkmode=external -s -w" (gcc 15 on
Ubuntu 26.04).  .text starts with crt1.o at 0x402300; runtime.text is 0x402400.  Extracted with the
extension's own reader: the pclntab header, its function table, the records and names of runtime.main
and main.main, and the first 24 words of runtime.firstmoduledata (in .go.module).
"""

# generated from hello_go_cgo: (virtual address, zlib+base64 bytes)
GO_CGO_CHUNKS = (
    (0x4d7968, ('eNr7+P//fwYGRo7l7Axg8IMBFXhAaQ4nRjB9wB9CM1RB6A01rGA+ALcRCO0=')),  # 72 bytes
    (0x4e0ceb, ('eNorKs0rycxN1ctNzMxjAAAlQQTY')),  # 13 bytes
    (0x4ebb34, ('eNrLTczM08sFEgwAFM8DeQ==')),  # 10 bytes
    (0x52f618, ('eNol23mcb2P9APDnzj6lDCpTkSPkojRIprKcUIYsYx9LHBSTJRPRWMpBmEImxNiPFEPFZJ1oOVIZRKMsYz9kGVGuiiYpv/fn/v7w'
          'et/zfJ/zeT6f55w5u5RSyjdJqeEE06KUljDn4KYpFZxgatHOkgObpZS1plSFbSktsOxKaSgXh9PMulPq+bT1OcyKNdPbUurdnMum'
          'NMr6vf6L5feJw4z5Fv7jGAvOsuHiLbWvbCzWnGPDvs9Y/wP6M2PDnP2ftT7HWXGeDbOt/Leq+pizZMGpWF5NH5ZcPODfq6uLaQ3x'
          'mXGaxYfEY8m+rcXnKBvOMF9T3224tnamD6sj/Ii4n+O61mXRZx2W6+m7reUNxAo31Gc7MT5ufOYbGZeFbdOzvf7mcpi1ualZRW47'
          'aNenZD0oLtNO5sG/0x7mgSXn47d9bMcd9TsgpUlWX0ipS9/0RWOw5DSLL9leO/v9YHWwOEQdLA9T9y7ijIjL+gj7B6sjxd1Vvl/1'
          'bzZciOWjzPdu+nGSxdHG2l0f9rH8mjjMjxWHxQn6D/m9tF1YnqFuuddnpjTC8jvmmc13zeeeYp2jjTUblueKtRfPE4P5hDxYXCTu'
          '3to5yexSdX/e7yxYVmIwXeE3c5T9QN0sf6huFpPG29cYLFleYz8Mf6yOQjvHmF/r36yuM//7ifNT9TG/wfyzvMm/9+fN/r5Y3aLu'
          'WP6Z+bNNitu0sfmlXGybrLYfhLebD1Z3yts2SjP6Mrvb9orl35unA/kH+wfrB/zH5iHb8SDtj5g/Vo9bNXzSusP6OACMsnhWnWxe'
          'UKdtX/1FTiz+qk6mf6jTvlBwjDUbZv9Up30jvaZO5pyJ5df9dqj/OMiSJdO/1MGCDRv22KfyBf+x5kgs/1sOzN6QF0umL1vvP/Jg'
          'w4L1m8Zl9V//Zvk/8xn93rLu4eI4sA2yYsls0aI0dXgc1xalhg177MtF66KUM29blEZYs2LVvijNMnU4IH5FOwfYdC5K4yy7F6X5'
          'r8Rxzvr+FmpOHBHHu0VpjhX7/G2Ub1+UxsJljMt8eeP6Gyk5zPQueTHnkmjngL+ZmhXLdy9KC8zfox5/OxUn429pRXn5G0q9i9IQ'
          'M04xZ9eouliw5DQr9hwjLofZsGZ676LU628w5whLzrBhdlwclxelUVacZfH+RWnx8cZbybyy5kwsr2zcr8dx17hMq8iTDdM3rJeZ'
          'J6ZVzdM34jhsnlh+0Dz52284Eq4mHtOHjO9YUK9lHKa19WfGvhO1c4zVOvqfGMdb/U+yPkeZPipfZlx8MjcU5+Q4zuofyxvp/03L'
          'LJj1mydW7DnF8ifM0ylx/DVPrJhO1b6p+WbOqfAz6j5NHRxkvZW6mQbsHyyYj8XxWt3MtradWXLxt+S7jbzCz9k/mLbX/9uWOcF8'
          'B3UzDep/uvV3Nk9Mu6gjlneV7xlx7JUXi93kxZpLmIbk5Rha7iUvNkyOpfne+rPgFMsDxDlLnIPUfVb8TZkPNofbP8b9fqR2FkeJ'
          'w3S0OI7F6WvisB4VJ5aPMR9ni8+C5bHmj9Vx4jhWF1+3fcJv2D5x7P6m7enYXZ3i74rZqeaNaczfwff4LduZBRs2316U+h3j89P1'
          'ZzpLnWzYf74449pZfFec8+N8sWjpuaA423yy5pJYPlf8C+J8oR4WE+q50PoXypsNqwvj/OHvL9o56BySXaw/a6aLrX+J+i+O84n6'
          '2bDrEl4mDqvLzSOz75tf55yaw8yvMC+XxvlG+2XG4TDLSe2s2evcVF1je7P8ie3Nhtnl2q81j+H1+rP+mfbv63er9vDn9hsWvzK/'
          'zm3Fr80Lq9+qP851d6nHua66Rz0sfq8e57zqXvUw3aeeWGbXlcZlwfoP6onlWXlfpY775c2SkyweECfOlQ+Kw4pTbNh1tfUfEofZ'
          'w+LEMnucU8s5ca6J85V6WDyq/h9Z73H1M2/UH8tPq9M5t35Gncz/bD9i9qy/j5/4/Tl/T0zPq5/5C+p3bk7z6mf+F/tFnKtfsl84'
          'Vzd/tV+w/pvtzPLv5mVKv39on4rznf0ull/X3zk9W7BfhG/oz/Qf/a9X51vqDF04d90Q55uWNHxDnG9a0iRrLmHT1pIGb4zzi/bw'
          'HS1pgVlPSxpyjVBxitnyLann5jgvtKQRViu2pNmb43jdkha7dihY3hLX0y1pLnxfS+qbjuNzSxoLV2pJzXRcF7ek/p/F8bgljbPk'
          'fCxnLSm/VVxO3BrHY/mx/mBLGnAtkm2mnTmX3BbXn/L+ufw5wXxz7azY/wtuZVzm2xuXaQd5upYpOMJysCXNsNqxJWW/Mg5HfxXX'
          'ni2pZr6zGw3XPCWHWHMqlncxP+Guxr89rtnMGxvOM9/HOL8WlwWL/f3OdID8op19d8Q1lTxYcuqOuIaynX6jzoOMx2rYekyj2n+r'
          'HwfYcIzVMeY/ltnzO+MeZz2WnGL9Deu5RivcMA0yO1E8NpxnOlkert2y08SLa7hvmafw29rv8vsZ5uOuuN61Pe+K613trvHys/S/'
          'O45v+jOdbb7vkQ/Hw3PEZ36u7elasP6e7cN0vnbmF4hzr3EvFJ/5Req4N45P2u/Tfrl21py9L66DW1Kva8niSu3MrtLO9BPzPGt9'
          'DrNixTRl+7Bkfr84P5Uvixvke38cj7T/UfvP5cX8F9pj+dfa/8TfisP8TnFi+S7z5xo2v9v8PRDHIfP6oDz+aPuy+ZP95cG4zrW/'
          'uMbNH7QdWHOK5UO2z8P6P2J7h4/Kn8Vj8p/z++P+bpg/YZ6ZnjQPrpHTU/Jm0ciP+dPm+dE43pjnR+N4oz/Tc9ofszyvHpZ/kTer'
          'l+XhGrta0pKmWbwqjyfielg9LP4tv1h+Qz2uwfP/qofpLf1jubU19TwV15+taYSpszXNPBX3160pa+J6szWNhm9rTbPM3t6aFj8t'
          '7jKtqWTDuafjeNKa+p7x+7KtaSzsaU3NM3FcEefP+i/Xmoo/x3Voa5pmtoJxn43r0NY0HL67NU09G9eZranrubiO1P+5uF7U/7m4'
          'PtT/ecvv15/5Sq2pjuWVW1Ove4jyA/JntYr8X0hLHxx0zft9VXFYr6E/izX1f1G/tdXFch11vRjXcepyD1J9RP7huq1pnllfaxp4'
          'Ke6fW1PFbD0PJF7m+q1piGkDecfyx4zn3iXfUH4sPi4P1huJ+zd59IvL/JPmJZY/1Zr6X+HG5pHlpubxlTj+mcclcdyT35J4ZiG/'
          'cCftr8ZxSp3MdzEuGy4wG2pNg3837p6taZJpr9al91AFh1jubR5jeR/1u4fK9xX/n3HvaFxW+4nvXirtL082BxiX+RfM++tx366u'
          '1+O+3Ty+Hscx9bqXSgdqDw+SD2t2uacqhs0bs4PlsxD39fJxj5UOkw/zEf3jnuur4r8R9+3ivBH37dqZHS2Oe66Gw8xHzSezY8zn'
          'm3HfLk+WJ9lOTKe22rf1O601TTCdbl5YcNA9WnOGPMIz5eFeLY23Lr1nq7+rHjbnmJe4ZzvX/LL+nvHC81qX3sNlF9hObDi3KK7V'
          'tLuXyy4yjy1xTWW+wsvNo3u78vva4x7vCvFb4xpHfPd49VXamV8tDptr7Qfu+dIN8mbNBWa/Mk/u/arafDC/wzy5B6x/Jz/mdxuP'
          '1T3G6xLn9+YjvN98MD1o/t0bVlx6r/iQuCwfNh/uEatHxGX5uLjuFfMnxGX1pLhhI657x+IZcZn+bL8Nn5XvO+T3XGsaZ8V55s+b'
          '/3da5gTTC61pCQsOLGucl+TB/GX9mf6qvUe+f7NdmL2ivSceCmpfTp2sWPzD9nLPWr5mezG9bj9m/S95r8AFeYf/1s7sP+bZPWzx'
          'pnbWnInl/9le7mmz1Lb03rbkDKuWtrTYvW3Wqp2prS3NsWKfe92ivS2Nhx1taQnLt7elQfew+TJtaYrpnW2pyz1rvmybayO/97Sl'
          'aabl2lKPe9eKw6wZ97Ll8m1pgfkK4rinbTjJ6l0ecLqnrTnE7N36s+jV7h635hDz9xqXFRdi+X3ixL3v+8VhxbgHzlbSnwUn2Kws'
          '/2hfpS0NuCeuPVAdZ7FqW5pnw7g3rj/YlsbCD2lnuaZ298jZYnFYcY7lWm0pc8+crdOWRllxmsW6bal3dcsf1c66ry3VTOvJaw2u'
          'b56Ys2LNBWYbqMO9d8XJuAf/mP5rsl8dLD6lfyxvrD9LDi6W9ybmg/mm6mPFvrh330wdbNiw2lwd7t2zLWxn1luqg+mz+ruXzzjG'
          'aiv9mbZuS/3u6SuOM31Of+bb6f8Ry9u3pZFwUH0smdb1+47yZc0JFjvJK9p3Ne+eCdSsWO5mfpnvLq8+cYaMz3KPtjTL/PP2y/Ws'
          'z5LlPvZXZvua9/W1czTcT39m++u/AQ8QJ/yCOtgcqI6PiXeQ/iw5zXrY/umZRHawOlgdIg6bEXE+7vcjjMt0pPo+Hs+Q1BfPLr7W'
          'tvTZhYNYmmbFHs8uGg6yPMb2YzrO34VnGQUHWXOC6eu2H3P2f1J/jrLh7CfjWY3xP6U/S+YnmPdYZt/Glkvbg+lE87pxPHsR3zOS'
          'gpPMTpGnZyQFh1hxatN4hiKfzYzDIWan68+C89HOzMuI7Az1MT/T7yw4z4p9n5bvuLxYnWN+2bB/c+udKy8WnGXFni34PfltEc8Q'
          '1B/L58l7i3jZoX1Ly5zcMs4v8vYsJ79QO7PKfsKa87F8uXn5rPV+YHyWnGPDPs9+yqts93DS+OGP9R+Ie1L9WfxU/4G4h/T36RlQ'
          'fr15YM1pFjfI1zOhdKPjVXiT/Y05uzwjKm42L6xYMd1iO0Y7B7cV5zZ1sPylOraL85f9OqyNz5L1dnEeM75nTOXv7HfM7jR+PHu6'
          '2/ieOZUcZPV78XaI85r6md+rTs+iqvvsL6xnxWN2v/F2lM8f1cOCFWsuxPID4u3EB8XbKc6D5j982HbzTKuYkx9LTjN/TB6ecRVP'
          'mgc2jf2H5dPmwbOu6hnxWD8rHot/iRcuiOfZV/6m7czyv8Zn9j957W75LXmx4QKL1J5yz8iytvY0waqjPTVs2L+H/t3taZz1Mu1p'
          'nukd+u9pmROsetrTEjbLtacBz9aq5fVnw/l41vae9qXP2gpOML1P/73jfNGe+j4vPkc+H+eN9jTFfCW/s2L/PnG+EI/5B9rTXLhK'
          'e+rdl1l7GmLJKlxV3qyZFXH+aE/D4Wrixku9NdpT137GWbPdscr6i9vTNEsuMK3Vngb3j/OJ8cJ15c9sPXV5NlhsYBzmG+rPkv1f'
          'kB9HWWzUnmZjmb1fjPOF/JizYsF5luw7UH0cZc2aDbs8e0yfkAeLTeQdy5u1p55hcTZXz3CcP9rTJMst5MFm0Dhf0r6j/sx2Eudg'
          '7SxY72x8lrsYP9p3Nf4h4u3WnsYOieO8vMM929PiQ+O4bnuw3q89zTAdYD4PE5+jzL6ofyyzxzPS8kB5MRtpX/rMtGTyzDQdYd6Y'
          'H2k+WX7V+KyZj2g/yv7A4mjbm9mour8Sx211sGHXEfofq44j4lm77XVEHLeNe2Qcn43LVBqXDXu/GsdZeTI/VZ7MTlPXUXEcVe9R'
          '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')),  # 15676 bytes
    (0x543570, ('eNp70MbCYD2ZgQEADW8COQ==')),  # 8 bytes
    (0x55ae20, ('eNpLuMvJ0OLIyAAADB4CDQ==')),  # 8 bytes
    (0x583ca0, ('eNrLqPRlAIENUPqAIyMKXbDbD0znMTOg0BonIeIOWgwodMZniPgGJhYUWuJbEIS/gwmFhomvYGdAoROWhUMYKg5gSpHJC4VvAOUD'
          'AEhYFiw=')),  # 192 bytes
)
GO_CGO_SECTIONS = {  # name: (address, size), as the ELF section headers say
    '.note.gnu.build-id': ('0x400388', '0x24'),
    '.note.go.buildid': ('0x4003ac', '0x64'),
    '.interp': ('0x400410', '0x1c'),
    '.gnu.hash': ('0x400430', '0x30'),
    '.dynsym': ('0x400460', '0x4c8'),
    '.dynstr': ('0x400928', '0x2c0'),
    '.gnu.version': ('0x400be8', '0x66'),
    '.gnu.version_r': ('0x400c50', '0x60'),
    '.rela.dyn': ('0x400cb0', '0x48'),
    '.rela.plt': ('0x400cf8', '0x420'),
    '.init': ('0x402000', '0x1b'),
    '.plt': ('0x402020', '0x2d0'),
    '.text': ('0x402300', '0x9eac8'),
    '.fini': ('0x4a0dc8', '0xd'),
    '.rodata': ('0x4a1000', '0x36968'),
    '.gopclntab': ('0x4d7968', '0xa394f'),
    '.typelink': ('0x57b2c0', '0x80c'),
    '.itablink': ('0x57bae0', '0x88'),
    '.eh_frame_hdr': ('0x57bb68', '0x154'),
    '.eh_frame': ('0x57bcc0', '0x568'),
    '.note.gnu.property': ('0x57c228', '0x20'),
    '.note.ABI-tag': ('0x57c248', '0x20'),
    '.tbss': ('0x57ddf0', '0x8'),
    '.init_array': ('0x57ddf0', '0x8'),
    '.fini_array': ('0x57ddf8', '0x8'),
    '.dynamic': ('0x57de00', '0x1d0'),
    '.got': ('0x57dfd0', '0x18'),
    '.got.plt': ('0x57dfe8', '0x178'),
    '.data': ('0x57e160', '0x5792'),
    '.go.buildinfo': ('0x583900', '0x310'),
    '.go.fipsinfo': ('0x583c20', '0x78'),
    '.go.module': ('0x583ca0', '0x250'),
    '.noptrdata': ('0x583f00', '0x4ca2'),
    '.bss': ('0x588bc0', '0x20540'),
    '.noptrbss': ('0x5a9100', '0x155c0'),
}
