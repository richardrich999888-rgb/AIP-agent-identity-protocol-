import copy
import json
import sys
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource

folder = Path(sys.argv[2])
schemas = [json.loads((folder / name).read_text())
           for name in ('bom-1.6.schema.json', 'jsf-0.82.schema.json', 'spdx.schema.json')]
registry = Registry().with_resources((schema['$id'], Resource.from_contents(schema)) for schema in schemas)
root = next(schema for schema in schemas if schema['$id'].endswith('/bom-1.6.schema.json'))
validator = Draft7Validator(root, registry=registry)
bom = json.loads(Path(sys.argv[1]).read_text())
errors = list(validator.iter_errors(bom))
print('CycloneDX 1.6 schema errors:', len(errors))
assert not errors, errors
control = copy.deepcopy(bom)
probo = next(component for component in control['components'] if component['name'] == 'getprobo/probo')
probo['components'][0]['type'] = 'wrong'
negative_errors = list(validator.iter_errors(control))
print('Invalid child type, expected validation errors:', len(negative_errors))
assert len(negative_errors) == 1
