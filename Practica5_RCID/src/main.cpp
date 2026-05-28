#include <SPI.h>
#include <MFRC522.h>

#define RST_PIN  22
#define SS_PIN   5

MFRC522 mfrc522(SS_PIN, RST_PIN);

// ================= CONFIGURACIÓN DE UID =================
// UID del LLAVERO y TARJETA (cámbialos por los que leíste)
byte uidLlavero[] = {0x90, 0x69, 0x66, 0x43};
byte uidTarjeta[] = {0x13, 0xB9, 0xD6, 0x06};

// ================= LEDs opcionales =================
#define LED_LLAVERO  13
#define LED_TARJETA  14
#define LED_DENEGADO 27

// Clave por defecto para autenticar sectores
MFRC522::MIFARE_Key key;

// PROTOTIPOS de las funciones
bool compararUID(byte* uidBase);
void dumpMemory();
bool authenticateSector(byte sector);
void printBlockData(byte block, byte* buffer, byte bufferSize);
byte sectorToBlockAddress(byte sector);

void setup() {
  Serial.begin(115200);
  SPI.begin();
  mfrc522.PCD_Init();
  delay(100);

  pinMode(LED_LLAVERO, OUTPUT);
  pinMode(LED_TARJETA, OUTPUT);
  pinMode(LED_DENEGADO, OUTPUT);
  
  digitalWrite(LED_LLAVERO, LOW);
  digitalWrite(LED_TARJETA, LOW);
  digitalWrite(LED_DENEGADO, LOW);

  // Preparar la clave por defecto (6 bytes de 0xFF)
  for (byte i = 0; i < 6; i++) {
    key.keyByte[i] = 0xFF;
  }

  Serial.println(F("Sistema listo. Acerca una tarjeta para leer su memoria..."));
  Serial.println(F("---"));
}

void loop() {
  if (!mfrc522.PICC_IsNewCardPresent()) return;
  if (!mfrc522.PICC_ReadCardSerial()) return;

  Serial.print(F("UID leído: "));
  for (byte i = 0; i < mfrc522.uid.size; i++) {
    if (mfrc522.uid.uidByte[i] < 0x10) Serial.print(F("0"));
    Serial.print(mfrc522.uid.uidByte[i], HEX);
    Serial.print(F(" "));
  }
  Serial.println();

  bool identificado = false;

  if (compararUID(uidLlavero)) {
    Serial.println(F("=> LLAVERO reconocido"));
    Serial.println(F("mi nombre es Gerard Bustillo"));
    digitalWrite(LED_LLAVERO, HIGH);
    delay(500);
    digitalWrite(LED_LLAVERO, LOW);
    identificado = true;
    dumpMemory();  // Llamar a la función para volcar la memoria
  }
  else if (compararUID(uidTarjeta)) {
    Serial.println(F("=> TARJETA reconocida"));
    Serial.println(F("mi nombre es Gerard Bustillo"));
    digitalWrite(LED_TARJETA, HIGH);
    delay(500);
    digitalWrite(LED_TARJETA, LOW);
    identificado = true;
    dumpMemory();  // Llamar a la función para volcar la memoria
  }

  if (!identificado) {
    Serial.println(F("=> TAG NO AUTORIZADO"));
    digitalWrite(LED_DENEGADO, HIGH);
    delay(500);
    digitalWrite(LED_DENEGADO, LOW);
  }

  Serial.println(F("---"));
  mfrc522.PICC_HaltA();
  delay(500);
}

bool compararUID(byte* uidBase) {
  if (mfrc522.uid.size != 4) return false;
  for (byte i = 0; i < 4; i++) {
    if (mfrc522.uid.uidByte[i] != uidBase[i]) return false;
  }
  return true;
}

// Función principal para volcar toda la memoria de la tarjeta (16 sectores)
void dumpMemory() {
  Serial.println(F("\n============ VOLCANDO MEMORIA COMPLETA ============"));
  
  for (byte sector = 0; sector < 16; sector++) {
    // Autenticarse en el sector actual
    if (!authenticateSector(sector)) {
      Serial.print(F("Error al autenticar sector: "));
      Serial.println(sector);
      continue;  // Saltar a siguiente sector si falla autenticación
    }
    
    // Calcular el primer bloque del sector (0, 4, 8, 12, ... 60)
    byte blockAddr = sectorToBlockAddress(sector);
    
    Serial.print(F("\n---------- SECTOR "));
    Serial.print(sector);
    Serial.print(F(" | Bloque inicial: "));
    Serial.println(blockAddr);
    
    // Leer los 4 bloques del sector
    for (byte blockOffset = 0; blockOffset < 4; blockOffset++) {
      byte currentBlock = blockAddr + blockOffset;
      
      // Preparar buffer para recibir los datos (16 bytes por bloque)
      byte buffer[18];
      byte bufferSize = sizeof(buffer);
      
      // Leer el bloque actual
      MFRC522::StatusCode status = mfrc522.MIFARE_Read(currentBlock, buffer, &bufferSize);
      
      if (status != MFRC522::STATUS_OK) {
        Serial.print(F("Error al leer bloque "));
        Serial.print(currentBlock);
        Serial.print(F(": "));
        Serial.println(mfrc522.GetStatusCodeName(status));
        continue;
      }
      
      // Mostrar los datos del bloque
      printBlockData(currentBlock, buffer, bufferSize);
    }
  }
  
  Serial.println(F("\n============ FIN DEL VOLCADO ============"));
}

// Autenticación de un sector utilizando la clave por defecto
bool authenticateSector(byte sector) {
  byte blockAddr = sectorToBlockAddress(sector);
  MFRC522::StatusCode status = mfrc522.PCD_Authenticate(
      MFRC522::PICC_CMD_MF_AUTH_KEY_A,  // Usar clave A
      blockAddr,                         // Dirección del primer bloque del sector
      &key,                              // Puntero a la clave
      &(mfrc522.uid)                     // UID de la tarjeta
  );
  
  if (status != MFRC522::STATUS_OK) {
    Serial.print(F("Autenticación fallida en sector "));
    Serial.print(sector);
    Serial.print(F(": "));
    Serial.println(mfrc522.GetStatusCodeName(status));
    return false;
  }
  return true;
}

// Función para imprimir los 16 bytes de un bloque en formato hexadecimal
void printBlockData(byte block, byte* buffer, byte bufferSize) {
  Serial.print(F("  Bloque "));
  if (block < 10) Serial.print(F(" "));
  Serial.print(block);
  Serial.print(F(": "));
  
  // Mostrar los 16 bytes del bloque (o menos si bufferSize es menor)
  for (byte i = 0; i < bufferSize && i < 16; i++) {
    if (buffer[i] < 0x10) Serial.print(F("0"));
    Serial.print(buffer[i], HEX);
    Serial.print(F(" "));
  }
  Serial.println();
}

// Convertir número de sector (0-15) a dirección del primer bloque
byte sectorToBlockAddress(byte sector) {
  return sector * 4;
}