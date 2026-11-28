import base64
import hashlib
import streamlit as st
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

st.set_page_config(page_title="Interactive Cryptography App", layout="centered")
st.title("Interactive Cryptography Learning App")
st.write("تطبيق تفاعلي لفهم التشفير، الهاش، والتوقيع الرقمي")

tab1, tab2, tab3 = st.tabs(["1. Encryption & Decryption", "2. Hashing", "3. Digital Signature"])


def caesar_cipher(text, shift, decrypt=False):
    if decrypt:
        shift = -shift
    result = ""
    for char in text:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result += chr((ord(char) - base + shift) % 26 + base)
        else:
            result += char
    return result


with tab1:
    st.subheader("Encryption & Decryption")
    method = st.selectbox("اختر الخوارزمية", ["Caesar Cipher", "Simple Key Encoding"])
    mode = st.radio("العملية", ["Encrypt", "Decrypt"], horizontal=True)
    text_in = st.text_area("أدخل النص", "Hello Cybersecurity")

    if method == "Caesar Cipher":
        shift = st.slider("مقدار الإزاحة", 1, 25, 3)
        if st.button("تنفيذ"):
            out = caesar_cipher(text_in, shift, decrypt=(mode == "Decrypt"))
            st.success(f"النتيجة: {out}")
    else:
        key = st.text_input("أدخل مفتاحاً سرياً", "my-secret-key")
        if st.button("تنفيذ "):
            if not key:
                st.warning("اكتب مفتاحاً أولاً")
            else:
                if mode == "Encrypt":
                    xored = "".join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(text_in))
                    encoded = base64.b64encode(xored.encode()).decode()
                    st.success(f"النص المشفر: {encoded}")
                else:
                    try:
                        decoded_bytes = base64.b64decode(text_in.encode())
                        xored = decoded_bytes.decode()
                        plain = "".join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(xored))
                        st.success(f"النص الأصلي: {plain}")
                    except Exception:
                        st.error("النص المشفر غير صالح لفك التشفير")


with tab2:
    st.subheader("Hashing (SHA-256)")
    hash_input = st.text_area("أدخل نصاً لحساب الـ Hash", "Security is fun")
    if hash_input:
        digest = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()
        st.code(digest, language="text")


with tab3:
    st.subheader("Digital Signatures (RSA)")
    if "rsa_keys" not in st.session_state:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        st.session_state.rsa_keys = (private_key, public_key)

    private_key, public_key = st.session_state.rsa_keys
    message = st.text_area("الرسالة الأصلية للتوقيع", "Approve transfer of $100")

    if "signature" not in st.session_state:
        st.session_state.signature = None

    if st.button("توقيع الرسالة"):
        sig = private_key.sign(
            message.encode("utf-8"),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        st.session_state.signature = base64.b64encode(sig).decode()
        st.info("تم إنشاء التوقيع الرقمي بنجاح")

    if st.session_state.signature:
        st.text_area("التوقيع الرقمي", st.session_state.signature, height=70)
        verify_msg = st.text_input("جرّب عدّل الرسالة هنا وافحص التوقيع", value=message)
        if st.button("التحقق من التوقيع"):
            try:
                sig_bytes = base64.b64decode(st.session_state.signature.encode())
                public_key.verify(
                    sig_bytes,
                    verify_msg.encode("utf-8"),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )
                st.success("التوقيع صحيح")
            except Exception:
                st.error("التوقيع غير صالح")