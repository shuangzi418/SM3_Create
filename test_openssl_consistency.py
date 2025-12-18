import subprocess
import os
import sys
import time
from sm3 import SM3


def get_openssl_hash(input_data):
    """使用OpenSSL计算SM3哈希值"""
    try:
        # 使用临时文件处理所有类型的输入，避免命令行参数问题
        import tempfile
        
        with tempfile.NamedTemporaryFile(delete=False, mode='wb') as temp_file:
            if isinstance(input_data, str):
                # 字符串需要先编码为字节
                temp_file.write(input_data.encode('utf-8'))
            elif isinstance(input_data, bytes):
                # 直接写入字节数据
                temp_file.write(input_data)
            else:
                raise TypeError("输入数据必须是字符串或字节类型")
            temp_file_path = temp_file.name
        
        # 使用OpenSSL计算临时文件的哈希值
        cmd = f'openssl dgst -sm3 "{temp_file_path}"'
        result = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT)
        
        # 删除临时文件
        os.unlink(temp_file_path)
        
        # 解析OpenSSL输出，提取哈希值
        # 输出格式类似: (stdin)= 1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b
        hash_value = result.strip().split('= ')[1]
        return hash_value
    except subprocess.CalledProcessError as e:
        print(f"OpenSSL命令执行错误: {e.output}")
        return None
    except IndexError:
        print(f"无法解析OpenSSL输出: {result}")
        return None
    except Exception as e:
        print(f"计算哈希值时出错: {e}")
        return None


def get_openssl_file_hash(file_path):
    """使用OpenSSL计算文件的SM3哈希值"""
    try:
        cmd = f'openssl dgst -sm3 "{file_path}"'
        result = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT)
        
        # 解析OpenSSL输出，提取哈希值
        # 输出格式类似: 1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b
        hash_value = result.strip().split('= ')[1]
        return hash_value
    except subprocess.CalledProcessError as e:
        print(f"OpenSSL命令执行错误: {e.output}")
        return None
    except IndexError:
        print(f"无法解析OpenSSL输出: {result}")
        return None


def test_standard_cases():
    """测试标准用例与OpenSSL的一致性"""
    print("=== 标准测试用例验证 ===")
    
    sm3 = SM3()
    
    # 测试用例
    test_cases = [
        ("", "空字符串"),
        ("abc", "abc"),
        ("abcd" * 16, "abcd重复16次")
    ]
    
    all_passed = True
    
    for input_data, description in test_cases:
        print(f"\n测试: {description}")
        print(f"输入: {repr(input_data)}")
        
        # 使用sm3.py计算哈希
        sm3_hash = sm3.calculate_hash(input_data)
        print(f"sm3.py哈希: {sm3_hash}")
        
        # 使用OpenSSL计算哈希
        openssl_hash = get_openssl_hash(input_data)
        print(f"OpenSSL哈希: {openssl_hash}")
        
        # 比较结果
        if sm3_hash and openssl_hash:
            if sm3_hash == openssl_hash:
                print("✅ 结果一致")
            else:
                print("❌ 结果不一致")
                all_passed = False
        else:
            print("❌ 计算失败")
            all_passed = False
    
    return all_passed


def test_file_cases():
    """测试文件哈希与OpenSSL的一致性"""
    print("\n=== 文件测试验证 ===")
    
    sm3 = SM3()
    
    # 测试文件列表
    test_files = [
        "abc.txt",
        "kong.txt",
        "abcd16.txt"
    ]
    
    all_passed = True
    
    for file_name in test_files:
        file_path = os.path.join(os.getcwd(), file_name)
        
        if not os.path.exists(file_path):
            print(f"\n❌ 文件不存在: {file_name}")
            all_passed = False
            continue
        
        print(f"\n测试文件: {file_name}")
        
        # 使用sm3.py计算文件哈希
        sm3_hash = sm3.calculate_file_hash(file_path)
        print(f"sm3.py哈希: {sm3_hash}")
        
        # 使用OpenSSL计算文件哈希
        openssl_hash = get_openssl_file_hash(file_path)
        print(f"OpenSSL哈希: {openssl_hash}")
        
        # 比较结果
        if sm3_hash and openssl_hash:
            if sm3_hash == openssl_hash:
                print("✅ 结果一致")
            else:
                print("❌ 结果不一致")
                all_passed = False
        else:
            print("❌ 计算失败")
            all_passed = False
    
    return all_passed


def test_random_data():
    """测试随机数据与OpenSSL的一致性"""
    print("\n=== 随机数据测试验证 ===")
    
    sm3 = SM3()
    import random
    
    all_passed = True
    
    # 生成10组随机数据进行测试
    for i in range(10):
        # 生成随机长度（1-100字节）的随机数据
        length = random.randint(1, 100)
        random_bytes = bytes(random.getrandbits(8) for _ in range(length))
        
        print(f"\n测试 {i+1}/10: 随机数据 (长度: {length} 字节)")
        print(f"数据: {random_bytes.hex()}")
        
        # 使用sm3.py计算哈希
        sm3_hash = sm3.calculate_hash(random_bytes)
        print(f"sm3.py哈希: {sm3_hash}")
        
        # 使用OpenSSL计算哈希
        openssl_hash = get_openssl_hash(random_bytes)
        print(f"OpenSSL哈希: {openssl_hash}")
        
        # 比较结果
        if sm3_hash and openssl_hash:
            if sm3_hash == openssl_hash:
                print("✅ 结果一致")
            else:
                print("❌ 结果不一致")
                all_passed = False
        else:
            print("❌ 计算失败")
            all_passed = False
    
    return all_passed


def main():
    """主测试函数"""
    print("SM3算法与OpenSSL一致性测试")
    print("=" * 50)
    
    # 运行所有测试
    standard_passed = test_standard_cases()
    file_passed = test_file_cases()
    random_passed = test_random_data()
    
    print("\n" + "=" * 50)
    print("测试结果总结:")
    
    if standard_passed and file_passed and random_passed:
        print("✅ 所有测试通过！sm3.py与OpenSSL结果完全一致。")
        return 0
    else:
        print("❌ 部分测试失败！sm3.py与OpenSSL结果存在不一致。")
        return 1


if __name__ == "__main__":
    sys.exit(main())
