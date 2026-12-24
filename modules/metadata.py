
import os
from pathlib import Path
from PIL import Image
from pypdf import PdfReader


def extract_metadata(file_path):

    extension = Path(file_path).suffix.lower()

    metadata = {
        "File Name": os.path.basename(file_path),
        "File Size": f"{os.path.getsize(file_path)} bytes",
        "File Extension": extension,
        "File Format": "Unknown"
    }

    try:
        if extension in [".png", ".jpg", ".jpeg"]:
            with Image.open(file_path) as img:
                metadata["File Format"] = img.format
                metadata["Image Width"] = img.width
                metadata["Image Height"] = img.height
                metadata["Color Mode"] = img.mode

        elif extension == ".pdf":
            reader = PdfReader(file_path)
            metadata["File Format"] = "PDF"
            metadata["Page Count"] = len(reader.pages)

            if reader.metadata:
                metadata["PDF Title"] = reader.metadata.title or "Not available"
                metadata["PDF Author"] = reader.metadata.author or "Not available"

        else:
            metadata["File Format"] = extension.upper().replace(".", "")

    except Exception as error:
        metadata["Metadata Error"] = str(error)

    return metadata
