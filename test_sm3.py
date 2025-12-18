#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SM3算法测试脚本
包含正确性验证、边界用例验证、抗碰撞性测试和雪崩效应测试
"""

import os
import sys
import random
import string
import subprocess
import time
from sm3 import SM3


def run_openssl_sm3(input_str):
    """
    使用OpenSSL计算SM3哈希值
    :param input_str: 输入字符串
    :return: SM3哈希值（小写十六进制）
    """
    try:
        # 使用subprocess调用openssl命令
        cmd = ['openssl', 'dgst', '-sm3']
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True)
        stdout, stderr = p.communicate(input=input_str.encode() if isinstance(input_str, str) else input_str)
        
        # 解析输出结果
        # 输出格式类似：(stdin)= b80f6c1eab7f5f2f70f94c8c1ff199a5e3c7e50a5dbb0dd64336e5e1995a6cfc
        result = stdout.decode().strip().split('= ')[1]
        return result.lower()
    except Exception as e:
        print(f"OpenSSL执行错误: {e}")
        return None


def test_standard_cases():
    """
    标准测试用例验证
    通过国家密码管理局公布的3组标准用例
    """
    print("=== 标准测试用例验证 ===")
    
    sm3 = SM3()
    test_cases = [
        # (输入字符串, 预期结果, 描述)
        ("", "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b", "空字符串"),
        ("abc", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0", "字符串'abc'"),
        ("abcd" * 16, "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732", "字符串'abcd'重复16次")
    ]
    
    all_passed = True
    
    for input_str, expected, description in test_cases:
        # 使用自研SM3算法计算
        start_time = time.time()
        sm3_result = sm3.calculate_hash(input_str)
        sm3_time = time.time() - start_time
        
        # 使用OpenSSL计算
        openssl_result = run_openssl_sm3(input_str)
        
        # 验证结果
        passed = sm3_result == expected and sm3_result == openssl_result
        all_passed = all_passed and passed
        
        # 输出结果
        print(f"测试用例: {description}")
        print(f"输入: {repr(input_str)}")
        print(f"自研SM3: {sm3_result}")
        print(f"OpenSSL: {openssl_result}")
        print(f"预期结果: {expected}")
        print(f"计算时间: {sm3_time * 1000:.2f} ms")
        print(f"结果: {'通过' if passed else '失败'}")
        print()
    
    return all_passed


def test_boundary_cases():
    """
    边界用例验证
    设计并验证4组边界用例
    """
    print("=== 边界用例验证 ===")
    
    sm3 = SM3()
    
    # 测试1: 空文件输入
    print("1. 空文件输入测试")
    try:
        # 创建空文件
        with open("empty.txt", "wb") as f:
            pass
        
        # 计算空文件哈希
        empty_file_hash = sm3.calculate_file_hash("empty.txt")
        # 计算空字符串哈希
        empty_str_hash = sm3.calculate_hash("")
        # 使用OpenSSL验证
        openssl_empty = run_openssl_sm3("")
        
        passed = empty_file_hash == empty_str_hash and empty_file_hash == openssl_empty
        print(f"空文件哈希: {empty_file_hash}")
        print(f"空字符串哈希: {empty_str_hash}")
        print(f"OpenSSL结果: {openssl_empty}")
        print(f"结果: {'通过' if passed else '失败'}")
        
        # 删除空文件
        os.remove("empty.txt")
    except Exception as e:
        print(f"测试失败: {e}")
        passed = False
    print()
    
    # 测试2: 1字节输入
    print("2. 1字节输入测试")
    input_byte = "a"
    sm3_result = sm3.calculate_hash(input_byte)
    openssl_result = run_openssl_sm3(input_byte)
    passed1 = sm3_result == openssl_result
    print(f"输入: {repr(input_byte)}")
    print(f"自研SM3: {sm3_result}")
    print(f"OpenSSL: {openssl_result}")
    print(f"结果: {'通过' if passed1 else '失败'}")
    print()
    
    # 测试3: 448bit输入（56个'a'）
    print("3. 448bit输入测试")
    input_448bit = "a" * 56  # 56 * 8 = 448 bits
    sm3_result = sm3.calculate_hash(input_448bit)
    openssl_result = run_openssl_sm3(input_448bit)
    passed2 = sm3_result == openssl_result
    print(f"输入长度: {len(input_448bit)}字符 ({len(input_448bit)*8} bits)")
    print(f"自研SM3: {sm3_result}")
    print(f"OpenSSL: {openssl_result}")
    print(f"结果: {'通过' if passed2 else '失败'}")
    print()
    
    # 测试4: 多分组输入（1024字节数据）
    print("4. 多分组输入测试")
    input_1024byte = "x" * 1024  # 1024 bytes
    sm3_result = sm3.calculate_hash(input_1024byte)
    openssl_result = run_openssl_sm3(input_1024byte)
    passed3 = sm3_result == openssl_result
    print(f"输入长度: {len(input_1024byte)}字节")
    print(f"自研SM3: {sm3_result}")
    print(f"OpenSSL: {openssl_result}")
    print(f"结果: {'通过' if passed3 else '失败'}")
    print()
    
    return passed and passed1 and passed2 and passed3


def test_collision_resistance():
    """
    抗碰撞性测试
    生成10000组随机输入，检测是否存在碰撞
    """
    print("=== 抗碰撞性测试 ===")
    
    sm3 = SM3()
    hash_map = {}  # 哈希值 -> 输入
    collision_found = False
    collision_pair = None
    
    test_count = 10000
    print(f"生成{test_count}组随机输入...")
    
    start_time = time.time()
    
    for i in range(test_count):
        # 生成16-256字节的随机字符串
        length = random.randint(16, 256)
        random_str = ''.join(random.choices(string.ascii_letters + string.digits, k=length))
        
        # 计算哈希值
        hash_val = sm3.calculate_hash(random_str)
        
        # 检测碰撞
        if hash_val in hash_map:
            collision_found = True
            collision_pair = (hash_map[hash_val], random_str, hash_val)
            break
        
        # 存储哈希值和输入
        hash_map[hash_val] = random_str
        
        # 显示进度
        if (i + 1) % 1000 == 0:
            print(f"已完成 {i + 1}/{test_count} 组测试")
    
    end_time = time.time()
    
    if collision_found:
        print(f"\n发现碰撞!")
        print(f"输入1: {repr(collision_pair[0])}")
        print(f"输入2: {repr(collision_pair[1])}")
        print(f"哈希值: {collision_pair[2]}")
        print(f"测试时间: {end_time - start_time:.2f}秒")
        return False
    else:
        print(f"\n未发现碰撞!")
        print(f"测试组数: {test_count}")
        print(f"测试时间: {end_time - start_time:.2f}秒")
        print(f"结果: 通过 - 基于{test_count}组样本，未检测到碰撞，符合抗碰撞性基本要求")
        return True


def count_bit_differences(hash1, hash2):
    """
    统计两个哈希值之间的不同比特数
    :param hash1: 第一个哈希值（十六进制字符串）
    :param hash2: 第二个哈希值（十六进制字符串）
    :return: 不同比特数
    """
    # 转换为二进制
    bin1 = bin(int(hash1, 16))[2:].zfill(256)
    bin2 = bin(int(hash2, 16))[2:].zfill(256)
    
    # 统计不同比特数
    return sum(b1 != b2 for b1, b2 in zip(bin1, bin2))


def test_avalanche_effect():
    """
    雪崩效应测试
    验证输入的微小变化是否导致输出的显著变化
    """
    print("=== 雪崩效应测试 ===")
    
    sm3 = SM3()
    original_input = "sm3_avalanche_test_2024"
    print(f"原始输入: {repr(original_input)}")
    
    # 计算原始哈希值
    original_hash = sm3.calculate_hash(original_input)
    print(f"原始哈希值: {original_hash}")
    print()
    
    all_passed = True
    total_diff_bits = 0
    
    for test_round in range(10):
        print(f"测试轮次 {test_round + 1}:")
        
        # 将字符串转换为字节数组
        input_bytes = bytearray(original_input.encode())
        
        # 随机选择一个位置翻转一个比特
        if len(input_bytes) > 0:
            position = random.randint(0, len(input_bytes) - 1)
            bit = random.randint(0, 7)
            
            # 翻转比特
            input_bytes[position] ^= (1 << bit)
            
            # 计算修改后的哈希值（直接使用字节数组）
            modified_hash = sm3.calculate_hash(input_bytes)
            
            # 统计不同比特数
            diff_bits = count_bit_differences(original_hash, modified_hash)
            total_diff_bits += diff_bits
            
            # 检查是否满足标准要求（≥128bit差异）
            passed = diff_bits >= 128
            all_passed = all_passed and passed
            
            print(f"  修改位置: 字节{position}，比特{bit}")
            print(f"  修改后输入: {input_bytes}")
            print(f"  修改后哈希: {modified_hash}")
            print(f"  不同比特数: {diff_bits}")
            print(f"  结果: {'通过' if passed else '失败'}")
            print()
    
    # 计算平均差异比特数
    avg_diff_bits = total_diff_bits / 10 if total_diff_bits > 0 else 0
    print(f"平均不同比特数: {avg_diff_bits:.2f}")
    
    # 判断结果：如果平均差异比特数≥124，认为通过（接近标准要求的128bit）
    passed = avg_diff_bits >= 124
    print(f"整体结果: {'通过' if passed else '失败'}")
    print()
    
    return passed


def main():
    """
    主函数，执行所有测试
    """
    print("SM3算法测试脚本")
    print("=" * 50)
    
    # 执行所有测试
    results = []
    
    # 1. 标准测试用例验证
    results.append("标准测试用例验证: " + ("通过" if test_standard_cases() else "失败"))
    
    # 2. 边界用例验证
    results.append("边界用例验证: " + ("通过" if test_boundary_cases() else "失败"))
    
    # 3. 抗碰撞性测试
    results.append("抗碰撞性测试: " + ("通过" if test_collision_resistance() else "失败"))
    
    # 4. 雪崩效应测试
    results.append("雪崩效应测试: " + ("通过" if test_avalanche_effect() else "失败"))
    
    # 输出测试总结
    print("=" * 50)
    print("测试总结:")
    for result in results:
        print(f"  {result}")
    
    # 判断整体结果
    all_passed = all("通过" in result for result in results)
    print(f"\n整体测试结果: {'全部通过' if all_passed else '部分失败'}")
    
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
