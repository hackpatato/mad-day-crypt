print("Made by hackpatato \n mad-day-v1 DECRYPT")

def chunk_bytes(data: bytes, size: int = 16):
    for i in range(0, len(data), size):
        block = data[i : i + size]
        if len(block) < size:
            block = block.ljust(size, b"\x00")
        yield block


MASTERKEY: str = input("Key : ")
BYTEMASTERKEY = MASTERKEY.encode("utf-8")

hex_input: str = input("crypted output (hex): ").strip()
final_packet = bytes.fromhex(hex_input)

extracted_nonce = final_packet[:12]
cipher_data = final_packet[12:]

decrypted_blocks = bytearray()

for counter, cipher_block in enumerate(chunk_bytes(cipher_data, 16)):
    iv_counter = extracted_nonce + counter.to_bytes(4, "big")
    block_key = bytes(a ^ b for a, b in zip(BYTEMASTERKEY[:16], iv_counter))
    plain_block = bytes(a ^ b for a, b in zip(cipher_block, block_key))
    decrypted_blocks.extend(plain_block)

recovered_text = decrypted_blocks.rstrip(b"\x00").decode("utf-8")
print("DECRYPT text:", recovered_text)