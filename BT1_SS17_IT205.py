# các hàm xử lý chuỗi với list
# 
raw_logs = []
processed_logs = []

def clean_logs (log_input):
    # Tạo bảng xóa ký tự đặc biệt
    remove_chars = "!@#$"
    table = str.maketrans('', '', remove_chars)

    # Xóa ký tự đặc biệt
    cleaned_data = log_input.translate(table)

    # Tách log bằng dấu ;
    logs = cleaned_data.split(';')

    # Loại bỏ khoảng trắng dư thừa
    logs = [log.strip() for log in logs if log.strip()]

    return logs

# Hàm lọc log nguy hiểm
def filter_danger_logs(logs):

    # List Comprehension
    danger_logs = [
        log for log in logs
        if "ERROR" in log.upper() or "CRITICAL" in log.upper()
    ]

    return danger_logs

# Hàm mã hóa IP
def mask_ip_logs(logs):

    masked_logs = []

    # Duyệt từng log
    for log in logs:

        words = log.split()

        # Duyệt từng từ trong log
        for i in range(len(words)):

            # Nếu là địa chỉ IP
            if "." in words[i]:

                ip_parts = words[i].split('.')

                # Kiểm tra đúng 4 phần
                if len(ip_parts) == 4:

                    # Mã hóa 2 phần cuối
                    ip_parts[2] = "*"
                    ip_parts[3] = "*"

                    # Ghép lại IP mới
                    masked_ip = ".".join(ip_parts)

                    # Thay IP cũ bằng IP mới
                    words[i] = masked_ip

        # Ghép lại chuỗi log
        new_log = " ".join(words)

        masked_logs.append(new_log)

    return masked_logs

def main():
    while True:
        choice = input("""
        ============== SECURITY LOG ANALYZER ==============
        1. Nhập và làm sạch dữ liệu Log thô
        2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)
        3. Mã hóa địa chỉ IP (Masking)
        4. Đóng hệ thống
        ===================================================
        Chọn chức năng (1-4): """)

        match choice:
            case "1":
                print (f'\n--- NẠP DỮ LIỆU LOG ---')
                
                log_input = input(f'Nhập chuỗi log thô (cách nhau bởi dấu ;): ')

                raw_logs = clean_logs(log_input)

                print (f'Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.')

                print (f'\nDanh sách log sau khi làm sạch: ')
                for log in raw_logs:
                    print (log)
            case "2":
                print("\n--- LỌC CẢNH BÁO ---")

                # Gọi hàm lọc
                processed_logs = filter_danger_logs(raw_logs)

                if len(processed_logs) > 0:
                    print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")

                    for log in processed_logs:
                        print(f"- {log}")

                else:
                    print("Không tìm thấy cảnh báo nguy hiểm nào!")
            case "3":
                print("\n--- MÃ HÓA IP ---")

                    # Gọi hàm mã hóa
                safe_logs = mask_ip_logs(processed_logs)

                if len(safe_logs) > 0:

                    print("Báo cáo log an toàn:")

                    for index, log in enumerate(safe_logs, start=1):
                        print(f"{index}. {log}")

                else:
                    print("Không có log nguy hiểm để mã hóa!")
            case "4":
                print (f'Đóng hệ thống!')
                break
            case _:
                print (f'Lựa chọn không hợp lệ. Vui long nhập lại.')
main()