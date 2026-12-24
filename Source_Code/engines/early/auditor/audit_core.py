"""Load and validate the YAML front matter of a Skill."""

import yaml


def frontmatter(content):
    """Returns metadata, body, errors, parser. Never calls a handwritten parser YAML-valid."""
    lines = content.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, content, ["缺少开头 frontmatter 分隔符"], "none"
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return {}, content, ["frontmatter 未关闭"], "none"
    raw = "\n".join(lines[1:end])
    body = "\n".join(lines[end + 1 :])

    class UniqueLoader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        result = {}
        for keynode, valnode in node.value:
            key = loader.construct_object(keynode, deep=deep)
            if not isinstance(key, str):
                raise ValueError("元数据键必须为字符串")
            if key in result:
                raise ValueError("重复元数据键: " + key)
            result[key] = loader.construct_object(valnode, deep=deep)
        return result

    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        data = yaml.load(raw, Loader=UniqueLoader)
        if not isinstance(data, dict):
            return {}, body, ["frontmatter 必须为映射对象"], "PyYAML"
        errors = []
        for k in ("name", "description"):
            if not isinstance(data.get(k), str) or not data[k].strip():
                errors.append(k + " 必须为非空字符串")
        return data, body, errors, "PyYAML"
    except (yaml.YAMLError, ValueError, TypeError, RecursionError) as exc:
        return {}, body, ["YAML 解析失败: " + str(exc)[:300]], "PyYAML"
