import struct
import sys
import time


class SM3:
    def __init__(self, debug=False):
        # IV = 7380166f 4914b2b9 172442d7 da8a0600 a96f30bc 163138aa e38dee4d b0fb0e4e
        self.initial_vector = [
            0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
            0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
        ]
        # T_j 常量：T0-T15 (79cc4519) 和 T16-T63 (7a879d8a)
        self.T_0_to_15 = 0x79cc4519
        self.T_16_to_63 = 0x7a879d8a
        self.debug = debug

    @staticmethod
    def circular_shift(value, bits):
        """执行循环左移操作 X <<< bits，并进行 32 位截断"""
        # (A+B) mod 2^32 运算中的所有加法都需使用 & 0xFFFFFFFF

        bits = bits % 32
        return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF

    @staticmethod
    def bool_func_ff(x_val, y_val, z_val, round_num):
        """FF 布尔函数实现 (4.3 布尔函数)"""
        # 0 <= j <= 15: X ^ Y ^ Z [cite: 261, 267]
        if 0 <= round_num <= 15:
            return x_val ^ y_val ^ z_val
        # 16 <= j <= 63: (X & Y) | (X & Z) | (Y & Z) [cite: 261, 268]
        else:
            return (x_val & y_val) | (x_val & z_val) | (y_val & z_val)

    @staticmethod
    def bool_func_gg(x_val, y_val, z_val, round_num):
        """GG 布尔函数实现 (4.3 布尔函数)"""
        # 0 <= j <= 15: X ^ Y ^ Z [cite: 262, 269]
        if 0 <= round_num <= 15:
            return x_val ^ y_val ^ z_val
        # 16 <= j <= 63: (X & Y) | (~X & Z) [cite: 262, 270]
        else:
            # 32 比特非运算 (~X) [cite: 248]
            not_x_val = 0xFFFFFFFF ^ x_val
            return (x_val & y_val) | (not_x_val & z_val)

    @staticmethod
    def permutation_p0(x_val):
        """P0 置换函数 P0(X) = X ^ (X <<< 9) ^ (X <<< 17) (4.4 置换函数)"""
        return (x_val ^ SM3.circular_shift(x_val, 9) ^ SM3.circular_shift(x_val, 17)) & 0xFFFFFFFF

    @staticmethod
    def permutation_p1(x_val):
        """P1 置换函数 P1(X) = X ^ (X <<< 15) ^ (X <<< 23) (4.4 置换函数)"""
        return (x_val ^ SM3.circular_shift(x_val, 15) ^ SM3.circular_shift(x_val, 23)) & 0xFFFFFFFF

    @staticmethod
    def prepare_data(input_data):
        """数据预处理/消息填充函数 (5.2 填充)"""
        if isinstance(input_data, str):
            try:
                input_data = input_data.encode('utf-8')
            except UnicodeEncodeError:
                try:
                    input_data = input_data.encode('gbk')
                except Exception:
                    raise ValueError("无法将输入字符串编码为 UTF-8 或 GBK 字节流")

        # 消息长度 l (比特)
        original_length = len(input_data) * 8
        # 1. 添加比特 '1' 到消息末尾 
        input_data += b'\x80'

        # 2. 添加 k 个 '0'，k 是满足 l + 1 + k ≡ 448 (mod 512) 的最小非负整数
        # 等价于 (len(input_data) * 8) ≡ 448 (mod 512)
        # 也就是 (len(input_data) * 8) - 448 必须是 512 的倍数
        # 由于上面添加了 '\x80' (8 bit)，所以现在是 len(input_data)*8 + 8 bit
        # 目标是 len(input_data)*8 模 512 等于 448
        # 也就是说 len(input_data) 模 64 等于 56
        while (len(input_data) % 64) != 56:
            input_data += b'\x00'

        # 3. 添加一个 64 位比特串，表示原始消息的长度 l
        # 大端模式 (big-endian) 存储 
        input_data += struct.pack('>Q', original_length)

        # 填充后的消息 m' 的比特长度为 512 的倍数 
        return input_data

    def expand_data_block(self, block):
        """消息扩展函数 (5.3.2 消息扩展)"""
        word_list = [0] * 68  # W0 到 W67
        derived_list = [0] * 64  # W'0 到 W'63

        # a) 将消息分组 B(i) 划分为 16 个字 W0, ..., W15 [cite: 297]
        for i in range(16):
            # 大端模式解析 4 字节为 32 位字
            word_list[i] = struct.unpack('>I', block[i * 4:(i + 1) * 4])[0]

        # b) FOR j = 16 TO 67
        for j in range(16, 68):
            # 修正 P1 的输入项: Wj-16 ^ Wj-9 ^ (Wj-3 <<< 15) [cite: 299]
            term1 = word_list[j - 16]
            term2 = word_list[j - 9]
            term3 = self.circular_shift(word_list[j - 3], 15)

            p1_input = term1 ^ term2 ^ term3

            temp_val = self.permutation_p1(p1_input)

            # 异或 Wj-13 <<< 7
            temp_val = (temp_val ^ self.circular_shift(word_list[j - 13], 7)) & 0xFFFFFFFF

            # 异或 Wj-6
            temp_val = (temp_val ^ word_list[j - 6]) & 0xFFFFFFFF

            # Wj 赋值 (P1(..)^..^..) [cite: 299]
            word_list[j] = temp_val

            # c) FOR j = 0 TO 63
        for j in range(64):
            # W'j = Wj ^ Wj+4 [cite: 302]
            derived_list[j] = word_list[j] ^ word_list[j + 4]

        return word_list, derived_list

    def compression_step(self, state_vector, words, derived_words):
        """压缩函数 CF (5.3.3 压缩函数)"""
        # ABCDEFGH 寄存器初始值 V(i) [cite: 307]
        a, b, c, d, e, f, g, h = state_vector

        for j in range(64):
            # 1. 确定常量 T_j 并进行 T_j <<< (j mod 32) [cite: 256, 258, 309]
            constant = self.T_0_to_15 if j < 16 else self.T_16_to_63
            # 修正: T_j 必须进行循环左移 j mod 32 位 [cite: 309]
            # 虽然 j < 32 时 j mod 32 = j, 但标准中明确要求此运算
            tj_shifted = self.circular_shift(constant, j % 32)

            # 2. SS1 计算 (SS1 ← ((A <<< 12) + E + (T_j <<< (j mod 32))) <<< 7) [cite: 309]
            # 所有加法都为 mod 2^32 算术加 [cite: 249]
            temp_a_12 = self.circular_shift(a, 12)
            ss1_input = (temp_a_12 + e + tj_shifted) & 0xFFFFFFFF
            ss1 = self.circular_shift(ss1_input, 7)

            # 3. SS2 计算 (SS2 ← SS1 ^ (A <<< 12)) [cite: 310]
            ss2 = ss1 ^ temp_a_12

            # 4. TT1 计算 (TT1 ← FFj(A,B,C) + D + SS2 + W'j) [cite: 311]
            ff_result = self.bool_func_ff(a, b, c, j)
            tt1 = (ff_result + d + ss2 + derived_words[j]) & 0xFFFFFFFF

            # 5. TT2 计算 (TT2 ← GGj(E,F,G) + H + SS1 + Wj) [cite: 311]
            gg_result = self.bool_func_gg(e, f, g, j)
            tt2 = (gg_result + h + ss1 + words[j]) & 0xFFFFFFFF

            # 6. 字寄存器更新 (并行更新)
            d_new = c  # D ← C [cite: 312]
            # C ← B <<< 9 [cite: 313]
            c_new = self.circular_shift(b, 9)
            b_new = a  # B ← A [cite: 314]
            a_new = tt1  # A ← TT1 [cite: 317]

            h_new = g  # H ← G [cite: 318]
            # G ← F <<< 19 [cite: 319]
            g_new = self.circular_shift(f, 19)
            f_new = e  # F ← E [cite: 320]
            # E ← P0(TT2) [cite: 321]
            e_new = self.permutation_p0(tt2)

            # 更新寄存器
            a, b, c, d = a_new, b_new, c_new, d_new
            e, f, g, h = e_new, f_new, g_new, h_new

        # 迭代压缩结果 V(i+1) = ABCDEFGH ^ V(i) [cite: 323, 324]
        result = [
            (a ^ state_vector[0]) & 0xFFFFFFFF, (b ^ state_vector[1]) & 0xFFFFFFFF,
            (c ^ state_vector[2]) & 0xFFFFFFFF, (d ^ state_vector[3]) & 0xFFFFFFFF,
            (e ^ state_vector[4]) & 0xFFFFFFFF, (f ^ state_vector[5]) & 0xFFFFFFFF,
            (g ^ state_vector[6]) & 0xFFFFFFFF, (h ^ state_vector[7]) & 0xFFFFFFFF
        ]

        return result

    def calculate_hash(self, data):
        processed_data = self.prepare_data(data)
        current_state = self.initial_vector.copy()

        block_count = len(processed_data) // 64

        for i in range(block_count):
            # 512 比特分组 B(i)
            block = processed_data[i * 64:(i + 1) * 64]

            # 消息扩展
            words, derived_words = self.expand_data_block(block)

            # 压缩函数 CF(V(i), B(i))
            current_state = self.compression_step(current_state, words, derived_words)

        # 杂凑值输出为 V(n) = ABCDEFGH (256 比特) [cite: 327, 328]
        hash_result = ''.join(f'{word:08x}' for word in current_state)
        return hash_result

    def calculate_file_hash(self, file_path):
        # ... (保持原样)
        try:
            with open(file_path, 'rb') as file:
                file_content = file.read()
            return self.calculate_hash(file_content)
        except FileNotFoundError:
            print(f"错误：找不到文件'{file_path}'")
            return None
        except Exception as error:
            print(f"处理文件时出错：{error}")
            return None

    @staticmethod
    def process_command_line():
        # ... (保持原样)
        if len(sys.argv) < 2:
            print("使用说明:")
            print("计算字符串哈希: python sm3.py -s \"输入字符串\"")
            print("计算文件哈希: python sm3.py -f 文件名")
            print("调试模式: python sm3.py -s \"abc\" --debug")
            return

        debug = '--debug' in sys.argv
        sm3_calculator = SM3(debug=debug)

        if sys.argv[1] == '-s':
            # 处理空字符串参数的情况
            input_string = sys.argv[2] if len(sys.argv) > 2 else ""
            start_time = time.time()
            result = sm3_calculator.calculate_hash(input_string)
            end_time = time.time()
            if result:
                print(f"输入内容: {input_string}")
                # 根据标准附录A.1.5的运算示例，输入 "abc" 的杂凑值应为 66c7101462eeedd9d1f2d46bdc10e4e24167c4875cf217a2297da02b814ba8e0 [cite: 354]
                print(f"哈希结果: {result}")
                print(f"计算时间: {(end_time - start_time) * 1000:.2f}毫秒")

        elif sys.argv[1] == '-f':
            filename = sys.argv[2]
            start_time = time.time()
            result = sm3_calculator.calculate_file_hash(filename)
            end_time = time.time()
            if result:
                print(f"文件路径: {filename}")
                print(f"哈希结果: {result}")
                print(f"计算时间: {(end_time - start_time) * 1000:.2f}毫秒")
        else:
            print("参数错误")


if __name__ == "__main__":
    SM3.process_command_line()