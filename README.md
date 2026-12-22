# lan-transfer — โปรแกรมส่ง-รับไฟล์ความเร็วสูงผ่าน Local LAN (Windows)

`lan-transfer` เป็นโปรแกรมส่ง-รับไฟล์แบบ **Standalone Single Binary (`lan-transfer.exe`)** เขียนด้วยภาษา **Go** โดยใช้ Standard Library ล้วน ออกแบบมาสำหรับการโอนไฟล์ขนาดใหญ่มาก (**200 GB+** ทั้งไฟล์ก้อนเดียวและโฟลเดอร์ที่มีไฟล์ย่อยจำนวนมาก) ให้วิ่งเต็มสปีดสาย LAN 1 Gbps (~110–115 MB/s) และรองรับ 2.5 Gbps / 10 Gbps+ โดยใช้ RAM ต่ำคงที่ (< 50 MB)

---

## จุดเด่นและสถาปัตยกรรม

- **Standalone Binary:** ก๊อปไฟล์ `lan-transfer.exe` ไปวางอีกเครื่องแล้วเปิดใช้ได้ทันที ไม่ต้องลง Runtime ใดๆ
- **Raw TCP Binary Framing:** ไม่มี overhead จาก HTTP multipart หรือ Base64 ปรับจูน TCP Read/Write Buffer 4 MB + `TCP_NODELAY` + Reusable 4 MB `io.CopyBuffer`
- **Constant Low RAM (< 50 MB):** Stream จากดิสก์ลง Socket และจาก Socket ลงดิสก์โดยตรง ไม่โหลดไฟล์เข้า RAM
- **Resume & `.part` Safe Write:** ฝั่งรับเขียนลง `<filename>.part` ก่อนและเปลี่ยนชื่อเป็นชื่อจริงเมื่อรับครบ 100% เท่านั้น หากหลุดกลางคันสามารถส่งต่อจาก byte เดิมได้ทันที (และข้ามไฟล์ที่มีอยู่แล้วขนาดตรงกันอัตโนมัติ)
- **Streaming SHA-256 Verification:** ตรวจความถูกต้องของไฟล์แบบ Streaming (รวมถึงตรวจ Hash เต็มไฟล์หลัง Resume) รองรับ `--no-verify` หากต้องการข้าม
- **Auto-Discovery (ค้นหา IP/Port อัตโนมัติ):** ฝั่งส่งสแกนหาเครื่องรับในวง LAN อัตโนมัติผ่าน UDP Broadcast (พอร์ต `9001`) ไม่ต้องพิมพ์ IP หรือ Port เอง (พร้อม fallback ให้กรอก IP:Port เองได้เสมอ)
- **Auto Show Local IP:** ฝั่งรับแสดง IPv4 ของการ์ด LAN ในเครื่องทันทีเผื่อกรณีต้องการกรอกเอง
- **Dual Mode (Interactive + CLI):** ดับเบิลคลิกใช้งานผ่านเมนู หรือรันผ่าน CLI Flags สำหรับ Script

---

## วิธี Build

รันไฟล์ `build.bat` (หรือดับเบิลคลิก):

```cmd
build.bat
```

จะได้ไฟล์ `lan-transfer.exe` ขนาดประมาณ 3–4 MB ที่พร้อมก๊อปไปรันบนเครื่อง Windows 64-bit ได้ทันที

---

## เปิด Windows Firewall พอร์ต TCP 9000 + UDP 9001 (ทำที่เครื่องฝั่งรับ)

เปิด **PowerShell (Run as Administrator)** บนเครื่องฝั่งรับ แล้วรันคำสั่ง 1 บรรทัดนี้ (เปิดทั้งพอร์ตส่งไฟล์ TCP 9000 และพอร์ตค้นหาอัตโนมัติ UDP 9001):

```powershell
New-NetFirewallRule -DisplayName "LAN Transfer TCP 9000" -Direction Inbound -Protocol TCP -LocalPort 9000 -Action Allow -Profile Private,Domain,Public; New-NetFirewallRule -DisplayName "LAN Transfer Discovery UDP 9001" -Direction Inbound -Protocol UDP -LocalPort 9001 -Action Allow -Profile Private,Domain,Public
```

*(หากใช้งานเสร็จแล้วต้องการลบกฎ Firewall ออก ให้รัน: `Remove-NetFirewallRule -DisplayName "LAN Transfer TCP 9000","LAN Transfer Discovery UDP 9001"`)*

---

## วิธีใช้งาน

### แบบที่ 1: โหมด Interactive (ดับเบิลคลิก `lan-transfer.exe`)

1. **เครื่องฝั่งรับ:** ดับเบิลคลิก `lan-transfer.exe` → เลือก `1` (รับไฟล์) → กด Enter ใช้พอร์ต `9000` → ระบุโฟลเดอร์ปลายทาง เช่น `D:\Received`
   - โปรแกรมจะเปิด **Auto-Discovery (UDP 9001)** และแสดง Local LAN IPv4 ไว้ให้พร้อมกัน
2. **เครื่องฝั่งส่ง:** ดับเบิลคลิก `lan-transfer.exe` → เลือก `2` (ส่งไฟล์)
   - โปรแกรมจะ **สแกนหาเครื่องรับในวง LAN อัตโนมัติ** แล้วแสดงชื่อเครื่องพร้อม IP:Port ให้เลือก (กด Enter เพื่อเลือกเครื่องที่เจอได้ทันทีโดยไม่ต้องพิมพ์ IP/Port) → พิมพ์หรือลากไฟล์/โฟลเดอร์มาวางได้เลย

### แบบที่ 2: โหมด CLI Flags

**เครื่องฝั่งรับ (Receive):**
```cmd
lan-transfer.exe --mode receive --port 9000 --out "D:\Received"
```

**เครื่องฝั่งส่งแบบค้นหาเครื่องรับอัตโนมัติ (ไม่ต้องใส่ `--to`):**
```cmd
lan-transfer.exe --mode send --path "D:\Source"
```

**เครื่องฝั่งส่งแบบระบุ IP:Port เอง:**
```cmd
lan-transfer.exe --mode send --to 192.168.10.1:9000 --path "D:\Source"
```

**ตัวเลือกเพิ่มเติม (Optional Flags):**
- `--no-verify` : ข้ามการตรวจสอบ SHA-256 (ใช้ได้ทั้งฝั่งส่งหรือฝั่งรับ)
- `--buf-mb 4` : กำหนดขนาด TCP/Copy Buffer เป็น MB (ค่าเริ่มต้น `4` MB, สามารถปรับเป็น `8` หรือ `16` สำหรับ LAN 2.5G/10G)
- `--once` : (ฝั่งรับ) ปิดโปรแกรมอัตโนมัติหลังรับไฟล์เสร็จ 1 รอบ
- `--discover-port 9001` : เปลี่ยนพอร์ต UDP สำหรับ Auto-Discovery (ค่าเริ่มต้น `9001`)
- `--no-discover` : (ฝั่งรับ) ปิดการตอบรับ Auto-Discovery

---

## คู่มือการเชื่อมต่อสาย LAN

### กรณีที่ 1: ต่อผ่านเราเตอร์ / สวิตช์ (Router / Switch)

1. เสียบสาย LAN (แนะนำ Cat5e หรือ Cat6 ขึ้นไป) จากเครื่องทั้งสองเข้าเราเตอร์หรือสวิตช์ตัวเดียวกัน
2. ตรวจสอบให้แน่ใจว่าสายได้ Link Speed เป็น **1.0 Gbps** หรือ **2.5 Gbps** (เช็กได้ใน Windows Settings → Network & Internet → Ethernet → Link speed)
3. เปิด Windows Firewall พอร์ต TCP 9000 ที่เครื่องรับ
4. รัน `lan-transfer.exe` โหมด Receive ที่เครื่องรับ แล้วนำ IP ที่แสดงบนหน้าจอ (เช่น `192.168.1.50:9000`) ไปกรอกฝั่งเครื่องส่งได้เลย

### กรณีที่ 2: เสียบสาย LAN ตรงระหว่างคอม 2 เครื่อง (PC-to-PC Direct Cable)

การ์ด LAN ยุคใหม่ (Gigabit+) รองรับ Auto-MDIX สามารถใช้สาย LAN ตรงธรรมดา (Cat5e/Cat6) เสียบเชื่อมระหว่าง 2 เครื่องได้เลยโดยไม่ต้องใช้สาย Crossover:

1. เสียบสาย LAN เชื่อมตรงระหว่างพอร์ต Ethernet ของเครื่องรับและเครื่องส่ง
2. ตั้งค่า **Static IPv4** ให้ทั้งสองเครื่อง (แนะนำเพื่อความเสถียรและต่อติดทันที):
   - เปิด **Control Panel → Network and Internet → Network Connections** → คลิกขวาที่ **Ethernet** → **Properties** → ดับเบิลคลิก **Internet Protocol Version 4 (TCP/IPv4)** → เลือก **Use the following IP address**:
   - **เครื่องรับ (PC 1):**
     - IP address: `192.168.10.1`
     - Subnet mask: `255.255.255.0`
     - Default gateway: *(เว้นว่างไว้)*
   - **เครื่องส่ง (PC 2):**
     - IP address: `192.168.10.2`
     - Subnet mask: `255.255.255.0`
     - Default gateway: *(เว้นว่างไว้)*
3. เปิด Windows Firewall พอร์ต TCP 9000 ที่เครื่องรับ (ระบุ `-Profile Private,Domain,Public` ตามคำสั่งด้านบน เพราะการต่อตรง Windows มักจัดเป็น Public Network)
4. รันโปรแกรม:
   - เครื่องรับ: `lan-transfer.exe --mode receive --port 9000 --out "D:\Received"`
   - เครื่องส่ง: `lan-transfer.exe --mode send --to 192.168.10.1:9000 --path "D:\Source"`

> **หมายเหตุ:** หากไม่ได้ตั้ง Static IP Windows จะแจก IP อัตโนมัติ (APIPA `169.254.x.x`) ภายในประมาณ 30–60 วินาที ซึ่ง `lan-transfer` จะตรวจจับและแสดงให้เห็นพร้อมป้าย `[Direct/APIPA]` เช่นกัน

---

## การ Resume เมื่อสายหลุดหรือไฟดับ

- ระหว่างรับไฟล์ โปรแกรมจะเขียนลงไฟล์ชั่วคราว `<ชื่อไฟล์>.part` และ Flush ข้อมูลที่รับมาแล้วลงดิสก์หากการเชื่อมต่อถูกตัด
- เมื่อต่อสายใหม่ เพียงรันคำสั่ง **Send เดิมอีกครั้ง**:
  - ไฟล์ที่ส่งเสร็จสมบูรณ์แล้ว (ขนาดตรงกัน) จะถูก **`[SKIP]`** อัตโนมัติ
  - ไฟล์ที่ค้างอยู่ในรูป `.part` จะถูก **`[RESUME]`** ต่อจาก byte ล่าสุดทันที พร้อมตรวจสอบ **SHA-256 ของทั้งไฟล์** เมื่อรับครบ 100%

---

## การรัน Automated Tests

```cmd
go test -v ./...
```

ชุดทดสอบจะจำลองการทำงานบน `localhost` ครบทั้ง 3 กรณี:
1. ส่งไฟล์เดี่ยว + ตรวจความถูกต้อง SHA-256
2. ส่งโฟลเดอร์ที่มีโครงสร้าง Subfolder ซ้อนกันหลายชั้น (รวมโฟลเดอร์ว่างและไฟล์ 0 byte) + ตรวจ SHA-256 ทุกไฟล์ + ทดสอบ Auto-Skip เมื่อส่งซ้ำ
3. จำลองการตัดการเชื่อมต่อกลางคัน (Mid-transfer disconnect) ตรวจว่ามีไฟล์ `.part` ค้างอยู่จริง แล้ว Resume ต่อจนครบ 100% พร้อมตรวจ SHA-256 เต็มไฟล์ผ่าน
