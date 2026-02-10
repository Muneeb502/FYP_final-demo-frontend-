import os
import zipfile
import shutil
import streamlit as st
from androguard.core.bytecodes.apk import APK
from androguard.core.resources import axml
from tempfile import TemporaryDirectory


def extract_apk(apk_path, output_dir):
    if not os.path.exists(apk_path):
        raise FileNotFoundError(f"APK not found: {apk_path}")

    # Create output directory
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir)
    os.makedirs(output_dir)

    app = APK(apk_path)

    # -------------------------------
    # Extract AndroidManifest.xml
    # -------------------------------
    manifest_path = os.path.join(output_dir, "AndroidManifest.xml")

    try:
        axml_obj = axml.AXMLPrinter(app.get_android_manifest_axml())
        manifest_xml = axml_obj.get_xml().encode("utf-8")

        with open(manifest_path, "wb") as f:
            f.write(manifest_xml)

    except Exception as e:
        st.error(f"Failed to decode manifest: {e}")

    # -------------------------------
    # Extract entire APK as raw ZIP
    # -------------------------------
    with zipfile.ZipFile(apk_path, 'r') as zip_ref:
        zip_ref.extractall(os.path.join(output_dir, "raw"))

    # -------------------------------
    # Save each DEX file
    # -------------------------------
    dex_output = os.path.join(output_dir, "dex")
    os.makedirs(dex_output, exist_ok=True)

    for i, dex in enumerate(app.get_all_dex()):
        dex_filename = f"classes{i}.dex"
        dex_path = os.path.join(dex_output, dex_filename)

        with open(dex_path, "wb") as f:
            f.write(dex)

    # -------------------------------
    # Save ZIP archive
    # -------------------------------
    final_zip = output_dir + ".zip"
    shutil.make_archive(output_dir, 'zip', output_dir)

    return final_zip, manifest_path


# --------------------------------------------------------
# STREAMLIT UI
# --------------------------------------------------------

st.title("🔎 Android APK Reverse Engineering Tool")
st.write("Upload an APK to extract its Manifest, DEX files, resources, and download a ZIP archive.")

uploaded_file = st.file_uploader("Upload APK File", type=["apk"])

if uploaded_file:
    st.success("APK uploaded successfully!")

    with TemporaryDirectory() as tmpdir:
        apk_path = os.path.join(tmpdir, uploaded_file.name)

        # Save uploaded file
        with open(apk_path, "wb") as f:
            f.write(uploaded_file.read())

        output_dir = os.path.join(tmpdir, "extracted_apk")

        if st.button("🔧 Start Extraction"):
            with st.spinner("Extracting APK..."):
                try:
                    zip_path, manifest_path = extract_apk(apk_path, output_dir)
                except Exception as e:
                    st.error(f"Extraction failed: {e}")
                    st.stop()

            st.success("Extraction Completed!")

            # Show manifest preview
            if os.path.exists(manifest_path):
                st.subheader("📄 AndroidManifest.xml Preview")
                with open(manifest_path, "r", encoding="utf-8", errors="ignore") as f:
                    manifest_content = f.read()
                st.code(manifest_content, language="xml")

            # Download zip file
            with open(zip_path, "rb") as zf:
                st.download_button(
                    label="⬇️ Download Extracted ZIP",
                    data=zf,
                    file_name="apk_extracted.zip",
                    mime="application/zip"
                )

            st.info("All extracted files include resources, dex, assets, and Manifest.")


st.markdown("---")
st.caption("Educational Reverse Engineering Tool • Safe • Static Analysis Only")
