package fallback

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"
)

type File struct {
	path string

	// 主循环串行调用 Reload，记住上次读取的内容，避免重复解析和报错。
	lastRead []byte
	hasRead  bool

	mu    sync.RWMutex
	rules Rules
}

func NewFile(path string) *File {
	return &File{path: path}
}

// Reload 完整校验后才发布规则。无效文件保留上一份有效配置。
// 缺失的可选文件等同于空规则列表，方便在未配置 ConfigMap 时运行。
func (f *File) Reload() (bool, error) {
	if f.path == "" {
		return false, nil
	}
	data, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte("fallback: []")
	} else if err != nil {
		return false, fmt.Errorf("读取规则文件: %w", err)
	}
	if f.hasRead && bytes.Equal(data, f.lastRead) {
		return false, nil
	}
	f.lastRead = data
	f.hasRead = true

	rules, err := parse(data)
	if err != nil {
		return false, fmt.Errorf("规则文件 %q: %w", f.path, err)
	}
	f.mu.Lock()
	f.rules = rules
	f.mu.Unlock()
	return true, nil
}

// Snapshot 取出一份只读规则，同一条事件的两端可以使用同一个版本。
func (f *File) Snapshot() Rules {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.rules
}
