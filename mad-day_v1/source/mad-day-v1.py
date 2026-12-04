import os
print("Made by hackpatato \n mad-day-v1")
#get inputs
while True:
  print("plase enter your key. your key min 16 letter (only utf-8)")
  MASTERKEY: str = input()
  if len(MASTERKEY) == 16:
    print("okey")
    break
  else: 
    print("ı said only utf-8 and 16 letter and you said .", MASTERKEY)    
BYTEMASTERKEY  = MASTERKEY.encode("utf-8")

while True:

  print("plase enter your text(only utf-8)")
  MAİNTEXT: str =input()
  if len(MAİNTEXT) == 0:
    print("error")
  else:
    print("ok")
    break
BYTEMAİNTEXT = MAİNTEXT.encode("utf-8")

# parse 16 byte
def chunk_bytes(data: bytes, size: int = 16):
    for i in range(0, len(data), size):
        block = data[i : i + size]
        if len(block) < size:
            block = block.ljust(size, b"\x00")
        yield block
# nonce
nonce = os.urandom(12)
# crypt blocks
encrypt_blocks = bytearray()
#xor and counter
for counter, block in enumerate(chunk_bytes(BYTEMAİNTEXT, 16)):
  ivCounter = nonce + counter.to_bytes(4, "big")
  block_key = bytes(a ^ b for a, b in zip(BYTEMASTERKEY[:16], ivCounter))
  cipher_block = bytes(a ^ b for a, b in zip(block, block_key))
  encrypt_blocks.extend(cipher_block)

final_packet = nonce + bytes(encrypt_blocks)
print("output (hex):", final_packet.hex())