# Delta-Virus
Virus nay sẽ lây nhiễm sang 3 file khác khi nạn nhân mở file bị nhiễm và sẽ tiếp tục lây nhiễm nhiễm sang các file khác nếu mở các file mới bị nhiễm
1 vius lây nhiễm PEx86:
- Chèn đoạn code virus vào file muốn lây nhiễm
- Chuyển entrypoint (địa chỉ lệnh đầu tiên của file được thực hiện) đến vùng code thực thi của virus
- Xong khi lây nhiễm xong sẽ trả quyền điều khiển cho host

Được viết và biên dịch bằng MASM, thực hiện lây file bằng cách nhấn vào bị lây nhiễm trong folder (sẽ hiện ra message box ghi, cmd và 3 file khác sẽ bị nhiễm)
  
