def forge(oracle) -> bytes:
    info = oracle.info()
    print("message:     ", info["message"])
    print("public key A:", info["public_key"].hex())

    # ZIP215 mode checks that  8 * (R + k*A - S*B)  is the zero point.
    # A has small order, so 8*k*A is already the zero point, for every number k.
    # The message is only used to compute k, so it does not matter any more.

    # Choose any number S from 1 to 2**252 and write it as 32 bytes, lowest byte first.
    S = (12345).to_bytes(32, "little")

    # What is left of the check is 8 * (R - S*B).
    # It is the zero point when R is the point S*B. No private key is needed.
    R = oracle.multiply_base(S)

    return R + S
