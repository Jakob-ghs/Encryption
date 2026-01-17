from  cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import os
import base64


def derive_key(password:str, salt:bytes) -> bytes:#die Funktion legt fest wie gehast werden soll. als Paramter wird das Passwort was als sting kommt und der salt der als bytes kommt
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),#es wird sha 256 verwendet
        length=32,#mit einer bytes länge von 32
        salt=salt,#zusätzliche wird noch ein salt drangehänt damit das selbe passwort ein unterschiedlichen hash hat
        iterations=100000,#der Vorgange wird 100000 mal wiederholt bedeuutet hash+salt=ergebnis dieser ergebiss+hash+salt und immer so weiter und das 100000 mal sodas ein 32 langes passwort entsteht
        backend=default_backend()
    )
    key=kdf.derive(password.encode())#hier wird mit den oben festegelegden werten gehast
    return base64.urlsafe_b64encode(key)#(muss ich nochmal nachschaun

def encrypt_file(password:str, filename:str):#
    salt = os.urandom(16)#Der salt wird erstellt,ein random 16 stelliger bytes code
    key=derive_key(password, salt)#Dannach wird die Funktion zu hasen aufgerufen damit das sichert Passwort erstellt werden kann,dabei wird der salt übergebn und das klartext passwort was zuvor bei der main Funktion übergeben worden ist
    fernet = Fernet(key)#damit wird mit Fernet der Key erstellt, ab jetz kann man mit fernet  ver und entschlüssel.Der key ist das ergebiss der Hash Funktion von oben

    with open(filename, "rb") as f:#Die Datei soll in bytes gelsen werden also "b" für die bytes da fernet nur mit bytes abrbeitet und das "r" heis die Datei soll gelesen werden.
        file_data = f.read()#die ganze datei also der inhalt wird in de variable file_data gespreichert


    encrypted = fernet.encrypt(file_data)#hier wird alles für die verschlüsselung vorberietet, encrypted ist die variable, fernt hat den schlüssel mit encrypt wird dann die Datei aufgeufen die zuvor gelesen worden ist. Das encrypt ist ein modul von cryptograph und verschlüsselt die Datei

    with open(filename, "wb") as lien:#Die Datei wird im bytes modus zu schreiben geöffent
        lien.write(salt+ encrypted)#man schreibt nun einaml den salt rein da mann die Datei sonst nicht wieder entschlüsseln könnte, danach ruft man mit encrypted die Variable von vorher auf. Diese verschlüsselt dann den ganezn inhalt


def decrypt_file(password:str, filename:str):
    with open(filename, "rb") as line:
        file_content = line.read()

    salt=file_content[:16]
    encrypted = file_content[16:]
    key=derive_key(password, salt)
    fernet = Fernet(key)
    decrypted = fernet.decrypt(encrypted)


    with open(filename, "wb") as file:
        file.write(decrypted)




def main():
    Abfrage=input("Was möchtest du tun? Verschlüsseln (1) Entschlüsseln (2)")
    if Abfrage == "1":
        Password=input("Bitte erstelle ein Passwort!")
        filename=input("Welche Datei möchtest du Verschlüsseln?")
        encrypt_file(Password, filename)
        print("Datei erfolgreich verschlüsselt")
    elif Abfrage == "2":
        Password =input("Bitte gebe dein  Passwort ein!")
        filename =input("Welche Datei möchtest du Entschlüsseln?")
        decrypt_file(Password, filename)
        print("Datei erfolgreich entschlüsselt")



main()